package cryptoscan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// Version is the semantic version of the pba-cryptoscan CLI and domain engine.
const Version = "0.1.0"

// Scanner resource bounds to prevent local DoS on adversarial directory trees.
const (
	DefaultMaxFileBytes  int64 = 2 * 1024 * 1024   // 2 MiB default per-file cap
	MaxAllowedFileBytes  int64 = 16 * 1024 * 1024  // 16 MiB hard upper cap on --max-file-bytes
	DefaultMaxFiles      int   = 20000             // max files scanned per invocation
	DefaultMaxTotalBytes int64 = 128 * 1024 * 1024 // 128 MiB aggregate bytes read per invocation
	DefaultMaxDepth      int   = 64                // max directory recursion depth
)

// MaxPolicyFileBytes is the strict upper bound for custom --policy Rego files (512 KiB).
const MaxPolicyFileBytes int64 = 512 * 1024

// RedactedPrivateKeyMarker is emitted whenever private key or keystore material is detected.
const RedactedPrivateKeyMarker = "[REDACTED_PRIVATE_KEY]"

// RiskProfile selects the OPA compliance baseline profile.
type RiskProfile string

const (
	ProfileNISTCommercial RiskProfile = "nist_commercial"
	ProfileNSACNSA2       RiskProfile = "nsa_cnsa2"
)

// ParseRiskProfile validates and normalizes a risk profile name.
func ParseRiskProfile(raw string) (RiskProfile, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(ProfileNISTCommercial):
		return ProfileNISTCommercial, nil
	case string(ProfileNSACNSA2):
		return ProfileNSACNSA2, nil
	default:
		return "", fmt.Errorf("unsupported profile %q (expected %q or %q)", raw, ProfileNISTCommercial, ProfileNSACNSA2)
	}
}

// Severity represents the OPA policy decision level for a finding or overall scan.
type Severity string

const (
	SeverityPass Severity = "PASS"
	SeverityWarn Severity = "WARN"
	SeverityFail Severity = "FAIL"
)

// HNDLClass classifies findings by Harvest-Now-Decrypt-Later and Mosca urgency.
type HNDLClass string

const (
	HNDLImmediateLegacyBreak   HNDLClass = "immediate_legacy_break"
	HNDLAsymmetricMigration    HNDLClass = "hndl_asymmetric_migration"
	HNDLQuantumResistantVerify HNDLClass = "quantum_resistant_verified"
)

// ScanConfig configures an offline deterministic cryptographic scan.
type ScanConfig struct {
	TargetDir        string      `json:"target_dir"`
	Profile          RiskProfile `json:"profile"`
	CustomPolicyPath string      `json:"custom_policy_path,omitempty"`
	MaxFileBytes     int64       `json:"max_file_bytes"`
	MaxFiles         int         `json:"max_files,omitempty"`
	MaxTotalBytes    int64       `json:"max_total_bytes,omitempty"`
	MaxDepth         int         `json:"max_depth,omitempty"`
}

// CertMetadata holds strictly public, non-secret X.509 certificate metadata.
type CertMetadata struct {
	SubjectCN          string `json:"subject_cn,omitempty"`
	IssuerCN           string `json:"issuer_cn,omitempty"`
	NotBefore          string `json:"not_before"`
	NotAfter           string `json:"not_after"`
	Expired            bool   `json:"expired"`
	PublicKeyAlgorithm string `json:"public_key_algorithm"`
	KeyBits            int    `json:"key_bits,omitempty"`
	SignatureAlgorithm string `json:"signature_algorithm"`
	SHA256Fingerprint  string `json:"sha256_fingerprint"`
	SPKIOID            string `json:"spki_oid,omitempty"`
}

// CryptoFinding is a single deterministic cryptographic observation.
type CryptoFinding struct {
	ID                 string        `json:"id"`
	RuleID             string        `json:"rule_id"`
	RelPath            string        `json:"rel_path"`
	Line               int           `json:"line"`
	Language           string        `json:"language"`
	Category           string        `json:"category"`
	AssetType          string        `json:"asset_type"`
	Algorithm          string        `json:"algorithm"`
	Primitive          string        `json:"primitive"`
	KeyBits            int           `json:"key_bits,omitempty"`
	SignatureAlgorithm string        `json:"signature_algorithm,omitempty"`
	HNDLClass          HNDLClass     `json:"hndl_class"`
	NISTGuidance       string        `json:"nist_guidance"`
	Remediation        string        `json:"remediation"`
	Evidence           string        `json:"evidence"`
	Certificate        *CertMetadata `json:"certificate,omitempty"`
	Redacted           bool          `json:"redacted,omitempty"`
}

// ScanStats records bounded walk counters for auditability.
type ScanStats struct {
	FilesScanned         int `json:"files_scanned"`
	FilesSkippedOversize int `json:"files_skipped_oversize"`
	FilesSkippedLimit    int `json:"files_skipped_limit,omitempty"`
	FilesUnreadable      int `json:"files_unreadable,omitempty"`
	SymlinksSkipped      int `json:"symlinks_skipped"`
	DirectoriesSkipped   int `json:"directories_skipped"`
	DepthLimitSkipped    int `json:"depth_limit_skipped,omitempty"`
	CertificatesParsed   int `json:"certificates_parsed"`
	PrivateKeysDetected  int `json:"private_keys_detected"`
}

// ScanResult is the deterministic output of scanning a target directory.
type ScanResult struct {
	ToolVersion string          `json:"tool_version"`
	TargetName  string          `json:"target_name"`
	Profile     RiskProfile     `json:"profile"`
	Findings    []CryptoFinding `json:"findings"`
	Stats       ScanStats       `json:"stats"`
}

// PolicyItem is an individual OPA policy violation or warning.
type PolicyItem struct {
	FindingID   string   `json:"finding_id"`
	RuleID      string   `json:"rule_id"`
	RelPath     string   `json:"rel_path"`
	Line        int      `json:"line"`
	Algorithm   string   `json:"algorithm"`
	Severity    Severity `json:"severity"`
	Reason      string   `json:"reason"`
	Remediation string   `json:"remediation"`
}

// PolicyDecision is the structured verdict returned by the embedded OPA evaluator.
type PolicyDecision struct {
	Profile      RiskProfile  `json:"profile"`
	Status       Severity     `json:"status"`
	PolicySource string       `json:"policy_source"`
	FailCount    int          `json:"fail_count"`
	WarnCount    int          `json:"warn_count"`
	PassCount    int          `json:"pass_count"`
	Violations   []PolicyItem `json:"violations"`
	Warnings     []PolicyItem `json:"warnings"`
}

// ScanReport combines scan findings and OPA policy evaluation for JSON output.
type ScanReport struct {
	Scan     ScanResult     `json:"scan"`
	Decision PolicyDecision `json:"decision"`
}

// Scanner is the hexagonal port for offline repository cryptographic scanning.
type Scanner interface {
	Scan(ctx context.Context, cfg ScanConfig) (ScanResult, error)
}

// PolicyEvaluator is the hexagonal port for OPA/Rego baseline evaluation.
type PolicyEvaluator interface {
	Evaluate(ctx context.Context, res ScanResult) (PolicyDecision, error)
}

// ComputeFindingID derives a deterministic, stable identifier for a finding.
func ComputeFindingID(relPath string, line int, ruleID, algorithm string) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%d|%s|%s", relPath, line, ruleID, algorithm)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// SortFindings sorts findings deterministically by (RelPath, Line, RuleID, Algorithm)
// and removes exact duplicates on that key.
func SortFindings(findings []CryptoFinding) []CryptoFinding {
	if len(findings) == 0 {
		return []CryptoFinding{}
	}
	for i := range findings {
		if findings[i].ID == "" {
			findings[i].ID = ComputeFindingID(findings[i].RelPath, findings[i].Line, findings[i].RuleID, findings[i].Algorithm)
		}
	}
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.RelPath != b.RelPath {
			return a.RelPath < b.RelPath
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Algorithm != b.Algorithm {
			return a.Algorithm < b.Algorithm
		}
		return a.ID < b.ID
	})
	dedup := make([]CryptoFinding, 0, len(findings))
	for _, f := range findings {
		if len(dedup) > 0 {
			last := dedup[len(dedup)-1]
			if last.RelPath == f.RelPath && last.Line == f.Line && last.RuleID == f.RuleID && last.Algorithm == f.Algorithm {
				continue
			}
		}
		dedup = append(dedup, f)
	}
	return dedup
}

// SortPolicyItems sorts policy items deterministically.
func SortPolicyItems(items []PolicyItem) {
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.RelPath != b.RelPath {
			return a.RelPath < b.RelPath
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Algorithm != b.Algorithm {
			return a.Algorithm < b.Algorithm
		}
		return a.Reason < b.Reason
	})
}

// FindingSeverityMap builds a lookup from finding ID to effective OPA policy severity.
func FindingSeverityMap(res ScanResult, dec PolicyDecision) map[string]Severity {
	out := make(map[string]Severity, len(res.Findings))
	for _, f := range res.Findings {
		out[f.ID] = SeverityPass
	}
	for _, w := range dec.Warnings {
		out[w.FindingID] = SeverityWarn
	}
	for _, v := range dec.Violations {
		out[v.FindingID] = SeverityFail
	}
	return out
}
