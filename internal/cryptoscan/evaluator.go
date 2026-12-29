package cryptoscan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"
)

const (
	baselineDecisionQuery = "data.pba.cryptoscan.baseline.decision"
	defaultEvalTimeout    = 10 * time.Second
)

// blockedOPABuiltins strictly prevents network egress, host introspection,
// non-determinism, and stdout side effects from custom --policy Rego files.
var blockedOPABuiltins = map[string]struct{}{
	"http.send":           {},
	"net.lookup_ip_addr":  {},
	"opa.runtime":         {},
	"rego.metadata.rule":  {},
	"rego.metadata.chain": {},
	"time.now_ns":         {},
	"uuid.rfc4122":        {},
	"rand.intn":           {},
	"print":               {},
	"internal.print":      {},
}

// OPAEvaluator compiles and evaluates the authoritative baseline Rego policy in-process.
type OPAEvaluator struct {
	query        rego.PreparedEvalQuery
	policySource string
}

// NewEmbeddedEvaluator compiles the single embedded baseline.rego policy.
func NewEmbeddedEvaluator(ctx context.Context) (*OPAEvaluator, error) {
	return NewEvaluatorFromBytes(ctx, "embedded:policy/baseline.rego", "baseline.rego", DefaultBaselineRego)
}

// NewFileEvaluator loads a custom --policy Rego file safely (symlink-rejected, <= 512 KiB).
// Uses os.OpenRoot + dirRoot.Lstat + f.Stat to eliminate intra-directory symlink TOCTOU races.
func NewFileEvaluator(ctx context.Context, policyPath string) (*OPAEvaluator, error) {
	cleaned := strings.TrimSpace(policyPath)
	if cleaned == "" {
		return nil, errors.New("policy file path is empty")
	}
	absPath, err := filepath.Abs(filepath.Clean(cleaned))
	if err != nil {
		return nil, fmt.Errorf("resolve policy path: %w", err)
	}
	dir := filepath.Dir(absPath)
	base := filepath.Base(absPath)

	dirRoot, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open policy parent directory: %w", err)
	}
	defer func() { _ = dirRoot.Close() }()

	linfo, err := dirRoot.Lstat(base)
	if err != nil {
		return nil, fmt.Errorf("stat policy file: %w", err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("custom policy file must not be a symlink")
	}
	if !linfo.Mode().IsRegular() {
		return nil, errors.New("custom policy path must be a regular file")
	}
	if linfo.Size() > MaxPolicyFileBytes {
		return nil, fmt.Errorf("custom policy file exceeds %d byte limit", MaxPolicyFileBytes)
	}

	f, err := dirRoot.Open(base)
	if err != nil {
		return nil, fmt.Errorf("open policy file: %w", err)
	}
	defer func() { _ = f.Close() }()

	finfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat open policy file: %w", err)
	}
	if !finfo.Mode().IsRegular() {
		return nil, errors.New("custom policy file must be a regular file")
	}
	if finfo.Size() > MaxPolicyFileBytes {
		return nil, fmt.Errorf("custom policy file exceeds %d byte limit", MaxPolicyFileBytes)
	}

	raw, err := io.ReadAll(io.LimitReader(f, MaxPolicyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read policy file: %w", err)
	}
	if int64(len(raw)) > MaxPolicyFileBytes {
		return nil, fmt.Errorf("custom policy file exceeds %d byte limit", MaxPolicyFileBytes)
	}
	return NewEvaluatorFromBytes(ctx, "file:"+base, base, raw)
}

// NewEvaluatorFromBytes compiles Rego source bytes into a sandboxed prepared OPA evaluator.
func NewEvaluatorFromBytes(ctx context.Context, sourceLabel, moduleName string, regoSource []byte) (*OPAEvaluator, error) {
	if len(regoSource) == 0 {
		return nil, errors.New("rego policy source is empty")
	}
	if strings.TrimSpace(moduleName) == "" {
		moduleName = "baseline.rego"
	}
	prepared, err := rego.New(
		rego.Query(baselineDecisionQuery),
		rego.Module(moduleName, string(regoSource)),
		rego.UnsafeBuiltins(blockedOPABuiltins),
		rego.StrictBuiltinErrors(true),
	).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("compile OPA policy %q: %w", sourceLabel, err)
	}
	return &OPAEvaluator{
		query:        prepared,
		policySource: sourceLabel,
	}, nil
}

// Evaluate runs the compiled OPA policy against ScanResult with a fixed eval time
// and bounded timeout, returning a deterministic PolicyDecision.
func (e *OPAEvaluator) Evaluate(ctx context.Context, res ScanResult) (PolicyDecision, error) {
	if e == nil {
		return PolicyDecision{Status: SeverityFail}, errors.New("OPA evaluator is nil")
	}

	evalCtx, cancel := context.WithTimeout(ctx, defaultEvalTimeout)
	defer cancel()

	payload := map[string]any{
		"profile":  string(res.Profile),
		"findings": res.Findings,
	}
	rawInput, err := json.Marshal(payload)
	if err != nil {
		return PolicyDecision{Status: SeverityFail}, fmt.Errorf("marshal OPA input: %w", err)
	}
	var opaInput map[string]any
	if err := json.Unmarshal(rawInput, &opaInput); err != nil {
		return PolicyDecision{Status: SeverityFail}, fmt.Errorf("decode OPA input: %w", err)
	}

	rs, err := e.query.Eval(
		evalCtx,
		rego.EvalInput(opaInput),
		rego.EvalTime(time.Unix(0, 0).UTC()),
	)
	if err != nil {
		return PolicyDecision{Status: SeverityFail}, fmt.Errorf("evaluate OPA policy: %w", err)
	}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return PolicyDecision{Status: SeverityFail}, errors.New("OPA policy returned no decision (expected package pba.cryptoscan.baseline with decision rule)")
	}

	rawDecision, err := json.Marshal(rs[0].Expressions[0].Value)
	if err != nil {
		return PolicyDecision{Status: SeverityFail}, fmt.Errorf("marshal OPA decision: %w", err)
	}

	var dec PolicyDecision
	if err := json.Unmarshal(rawDecision, &dec); err != nil {
		return PolicyDecision{Status: SeverityFail}, fmt.Errorf("decode OPA decision: %w", err)
	}

	switch dec.Status {
	case SeverityPass, SeverityWarn, SeverityFail:
	default:
		return PolicyDecision{Status: SeverityFail}, fmt.Errorf("invalid OPA decision status %q", dec.Status)
	}

	if dec.Profile == "" {
		dec.Profile = res.Profile
	}
	dec.PolicySource = e.policySource
	if dec.Violations == nil {
		dec.Violations = []PolicyItem{}
	}
	if dec.Warnings == nil {
		dec.Warnings = []PolicyItem{}
	}
	SortPolicyItems(dec.Violations)
	SortPolicyItems(dec.Warnings)
	dec.FailCount = len(dec.Violations)
	dec.WarnCount = len(dec.Warnings)
	return dec, nil
}
