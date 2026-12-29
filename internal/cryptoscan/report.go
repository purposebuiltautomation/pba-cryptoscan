package cryptoscan

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"
	"text/tabwriter"
)

// RenderTerminalSummary formats an aligned CLI summary table (strictly ASCII/UTF-8, zero em-dashes).
func RenderTerminalSummary(res ScanResult, dec PolicyDecision) string {
	var b strings.Builder

	fmt.Fprintf(&b, "pba-cryptoscan v%s | Offline Cryptographic & PQC Baseline Scanner\n", res.ToolVersion)
	fmt.Fprintf(&b, "========================================================================\n")
	fmt.Fprintf(&b, "Target:        %s\n", res.TargetName)
	fmt.Fprintf(&b, "Profile:       %s\n", dec.Profile)
	fmt.Fprintf(&b, "Policy Source: %s\n", dec.PolicySource)
	fmt.Fprintf(&b, "OPA Verdict:   %s (FAIL=%d, WARN=%d, PASS=%d)\n",
		dec.Status, dec.FailCount, dec.WarnCount, dec.PassCount)
	fmt.Fprintf(&b, "Walk Stats:    files=%d certs=%d private_keys=%d symlinks_skipped=%d oversize_skipped=%d\n",
		res.Stats.FilesScanned,
		res.Stats.CertificatesParsed,
		res.Stats.PrivateKeysDetected,
		res.Stats.SymlinksSkipped,
		res.Stats.FilesSkippedOversize,
	)

	if len(res.Findings) == 0 {
		fmt.Fprintf(&b, "\nNo cryptographic findings detected. Repository passes baseline.\n")
		return b.String()
	}

	fmt.Fprintf(&b, "\nFindings (%d total):\n", len(res.Findings))
	tw := tabwriter.NewWriter(&b, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "SEVERITY\tLOCATION\tALGORITHM\tCATEGORY\tHNDL CLASS\tREMEDIATION")
	_, _ = fmt.Fprintln(tw, "--------\t--------\t---------\t--------\t----------\t-----------")

	sevMap := FindingSeverityMap(res, dec)
	for _, f := range res.Findings {
		sev := sevMap[f.ID]
		if sev == "" {
			sev = SeverityPass
		}
		loc := fmt.Sprintf("%s:%d", f.RelPath, f.Line)
		rem := truncateText(f.Remediation, 72)
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			sev, loc, f.Algorithm, f.Category, f.HNDLClass, rem)
	}
	_ = tw.Flush()
	return b.String()
}

// RenderMarkdownReport renders a 1-page Executive Markdown Summary ready for audit packets.
func RenderMarkdownReport(res ScanResult, dec PolicyDecision) string {
	var b strings.Builder
	sevMap := FindingSeverityMap(res, dec)

	fmt.Fprintf(&b, "# Cryptographic & PQC Baseline Audit Summary\n\n")
	fmt.Fprintf(&b, "- **Scanner:** `pba-cryptoscan` v%s (100%% offline, deterministic, embedded OPA/Rego)\n", res.ToolVersion)
	fmt.Fprintf(&b, "- **Target:** `%s`\n", escapeMarkdownInline(res.TargetName))
	fmt.Fprintf(&b, "- **Policy Profile:** `%s` (`%s`)\n", dec.Profile, escapeMarkdownInline(dec.PolicySource))
	fmt.Fprintf(&b, "- **OPA Policy Verdict:** **%s**\n\n", dec.Status)

	fmt.Fprintf(&b, "## Executive Metrics\n\n")
	fmt.Fprintf(&b, "| Metric | Count |\n")
	fmt.Fprintf(&b, "| --- | ---: |\n")
	fmt.Fprintf(&b, "| Blocking Violations (FAIL) | %d |\n", dec.FailCount)
	fmt.Fprintf(&b, "| PQC / HNDL Warnings (WARN) | %d |\n", dec.WarnCount)
	fmt.Fprintf(&b, "| Verified Quantum-Resistant / Modern Controls (PASS) | %d |\n", dec.PassCount)
	fmt.Fprintf(&b, "| Files Scanned | %d |\n", res.Stats.FilesScanned)
	fmt.Fprintf(&b, "| X.509 Certificates Parsed | %d |\n", res.Stats.CertificatesParsed)
	fmt.Fprintf(&b, "| Redacted Private Key / Keystore Artifacts | %d |\n", res.Stats.PrivateKeysDetected)
	fmt.Fprintf(&b, "| Symlinks / Oversize Files Skipped | %d / %d |\n\n", res.Stats.SymlinksSkipped, res.Stats.FilesSkippedOversize)

	fmt.Fprintf(&b, "## Blocking Violations (Immediate Remediation)\n\n")
	if len(dec.Violations) == 0 {
		fmt.Fprintf(&b, "None. No blocking legacy cryptography or committed private keys detected.\n\n")
	} else {
		fmt.Fprintf(&b, "| Location | Algorithm | Reason | Remediation |\n")
		fmt.Fprintf(&b, "| --- | --- | --- | --- |\n")
		for _, v := range dec.Violations {
			fmt.Fprintf(&b, "| `%s:%d` | `%s` | %s | %s |\n",
				escapeMarkdownCell(v.RelPath), v.Line,
				escapeMarkdownCell(v.Algorithm),
				escapeMarkdownCell(v.Reason),
				escapeMarkdownCell(v.Remediation))
		}
		fmt.Fprintf(&b, "\n")
	}

	fmt.Fprintf(&b, "## PQC Migration Backlog (HNDL / Shor's Algorithm Exposure)\n\n")
	if len(dec.Warnings) == 0 {
		fmt.Fprintf(&b, "None. No classical quantum-vulnerable asymmetric warnings under profile `%s`.\n\n", dec.Profile)
	} else {
		fmt.Fprintf(&b, "| Location | Algorithm | Risk Summary | Migration Target |\n")
		fmt.Fprintf(&b, "| --- | --- | --- | --- |\n")
		for _, w := range dec.Warnings {
			fmt.Fprintf(&b, "| `%s:%d` | `%s` | %s | %s |\n",
				escapeMarkdownCell(w.RelPath), w.Line,
				escapeMarkdownCell(w.Algorithm),
				escapeMarkdownCell(w.Reason),
				escapeMarkdownCell(w.Remediation))
		}
		fmt.Fprintf(&b, "\n")
	}

	fmt.Fprintf(&b, "## Complete Cryptographic Inventory\n\n")
	if len(res.Findings) == 0 {
		fmt.Fprintf(&b, "No cryptographic assets detected in scanned scope.\n\n")
	} else {
		fmt.Fprintf(&b, "| Severity | Location | Algorithm | Category | HNDL Class | Evidence |\n")
		fmt.Fprintf(&b, "| --- | --- | --- | --- | --- | --- |\n")
		for _, f := range res.Findings {
			sev := sevMap[f.ID]
			if sev == "" {
				sev = SeverityPass
			}
			ev := f.Evidence
			if f.Redacted {
				ev = RedactedPrivateKeyMarker
			}
			fmt.Fprintf(&b, "| **%s** | `%s:%d` | `%s` | `%s` | `%s` | `%s` |\n",
				sev,
				escapeMarkdownCell(f.RelPath), f.Line,
				escapeMarkdownCell(f.Algorithm),
				escapeMarkdownCell(f.Category),
				f.HNDLClass,
				escapeMarkdownCell(ev))
		}
		fmt.Fprintf(&b, "\n")
	}

	fmt.Fprintf(&b, "## Recommended Next Steps (NIST FIPS 203 / 204 / 205)\n\n")
	fmt.Fprintf(&b, "1. **Eliminate Blocking Legacy Primitives:** Purge any committed private keys/keystores, rotate exposed credentials, and retire MD5, SHA-1, RC4, DES/3DES, RSA < 2048, and TLS 1.0/1.1.\n")
	fmt.Fprintf(&b, "2. **Enable Hybrid Post-Quantum TLS:** Enforce TLS 1.3 with `X25519MLKEM768` (NIST FIPS 203) on external ingress and service-to-service boundaries to close Harvest-Now-Decrypt-Later exposure.\n")
	fmt.Fprintf(&b, "3. **Operationalize CBOM Governance:** Export CycloneDX 1.6 CBOM artifacts in CI/CD and gate pull requests with embedded OPA/Rego policy (`--fail-on fail`).\n")
	return b.String()
}

type htmlReportRow struct {
	Severity    string
	BadgeClass  string
	Location    string
	Algorithm   string
	Category    string
	HNDLClass   string
	Evidence    string
	Remediation string
}

type htmlCategoryCount struct {
	Category string
	Count    int
}

type htmlReportData struct {
	ToolVersion   string
	TargetName    string
	Profile       string
	PolicySource  string
	Status        string
	StatusClass   string
	FailCount     int
	WarnCount     int
	PassCount     int
	TotalFindings int
	Stats         ScanStats
	Categories    []htmlCategoryCount
	Rows          []htmlReportRow
}

var htmlReportTmpl = template.Must(template.New("cryptoscan_audit_report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; script-src 'none'; form-action 'none'; base-uri 'none';">
<title>pba-cryptoscan Audit Brief - {{.TargetName}}</title>
<style>
  :root {
    --bg: #f8fafc;
    --surface: #ffffff;
    --ink: #0f172a;
    --muted: #475569;
    --border: #e2e8f0;
    --fail-bg: #fef2f2;
    --fail-ink: #b91c1c;
    --fail-border: #fecaca;
    --warn-bg: #fffbeb;
    --warn-ink: #b45309;
    --warn-border: #fde68a;
    --pass-bg: #ecfdf5;
    --pass-ink: #047857;
    --pass-border: #a7f3d0;
    --accent: #0f172a;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 24px;
    background: var(--bg);
    color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    font-size: 13px;
    line-height: 1.45;
  }
  .page {
    max-width: 1080px;
    margin: 0 auto;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 24px 28px;
  }
  .header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 16px;
    border-bottom: 2px solid var(--border);
    padding-bottom: 14px;
    margin-bottom: 18px;
  }
  .brand {
    font-size: 11px;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--muted);
    font-weight: 600;
  }
  h1 {
    margin: 4px 0 6px 0;
    font-size: 20px;
    line-height: 1.2;
  }
  .meta {
    color: var(--muted);
    font-size: 12px;
  }
  .verdict {
    padding: 10px 16px;
    border-radius: 8px;
    font-weight: 700;
    font-size: 14px;
    text-align: center;
    min-width: 140px;
    border: 1px solid var(--border);
  }
  .status-fail { background: var(--fail-bg); color: var(--fail-ink); border-color: var(--fail-border); }
  .status-warn { background: var(--warn-bg); color: var(--warn-ink); border-color: var(--warn-border); }
  .status-pass { background: var(--pass-bg); color: var(--pass-ink); border-color: var(--pass-border); }
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 12px;
    margin-bottom: 18px;
  }
  .kpi {
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
    background: #fcfdff;
  }
  .kpi-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--muted);
  }
  .kpi-value {
    font-size: 22px;
    font-weight: 700;
    margin-top: 2px;
  }
  .kpi-fail { color: var(--fail-ink); }
  .kpi-warn { color: var(--warn-ink); }
  .kpi-pass { color: var(--pass-ink); }
  h2 {
    font-size: 14px;
    margin: 18px 0 8px 0;
    padding-bottom: 4px;
    border-bottom: 1px solid var(--border);
  }
  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 14px;
  }
  .chip {
    border: 1px solid var(--border);
    border-radius: 999px;
    padding: 4px 10px;
    font-size: 12px;
    background: #f8fafc;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 12px;
    margin-bottom: 16px;
  }
  th, td {
    text-align: left;
    padding: 7px 8px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
    word-break: break-word;
  }
  th {
    background: #f1f5f9;
    font-weight: 600;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    color: var(--muted);
  }
  code {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 11px;
    background: #f1f5f9;
    padding: 1px 4px;
    border-radius: 4px;
  }
  .badge {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 4px;
    font-weight: 700;
    font-size: 11px;
    border: 1px solid transparent;
  }
  .roadmap {
    background: #f8fafc;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 16px;
  }
  .roadmap ol {
    margin: 6px 0 0 18px;
    padding: 0;
  }
  .roadmap li {
    margin-bottom: 4px;
  }
  .footer {
    margin-top: 16px;
    font-size: 11px;
    color: var(--muted);
    display: flex;
    justify-content: space-between;
    border-top: 1px solid var(--border);
    padding-top: 10px;
  }
  @media print {
    body { background: #ffffff; padding: 0; }
    .page { border: none; border-radius: 0; padding: 0; max-width: none; }
    table { page-break-inside: auto; }
    tr { page-break-inside: avoid; }
  }
</style>
</head>
<body>
<div class="page">
  <div class="header">
    <div>
      <div class="brand">PurposeBuiltAutomation | pba-cryptoscan v{{.ToolVersion}}</div>
      <h1>Cryptographic &amp; PQC Baseline Audit Brief</h1>
      <div class="meta">
        Target: <code>{{.TargetName}}</code> |
        Profile: <code>{{.Profile}}</code> |
        Policy: <code>{{.PolicySource}}</code>
      </div>
    </div>
    <div class="verdict {{.StatusClass}}">
      OPA VERDICT<br>{{.Status}}
    </div>
  </div>

  <div class="kpi-grid">
    <div class="kpi">
      <div class="kpi-label">Blocking Violations (FAIL)</div>
      <div class="kpi-value kpi-fail">{{.FailCount}}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">PQC / HNDL Warnings (WARN)</div>
      <div class="kpi-value kpi-warn">{{.WarnCount}}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Verified Controls (PASS)</div>
      <div class="kpi-value kpi-pass">{{.PassCount}}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Files / Certs / Keys</div>
      <div class="kpi-value">{{.Stats.FilesScanned}} / {{.Stats.CertificatesParsed}} / {{.Stats.PrivateKeysDetected}}</div>
    </div>
  </div>

  <h2>CBOM Asset Breakdown</h2>
  <div class="chips">
    {{if .Categories}}
      {{range .Categories}}<span class="chip"><strong>{{.Category}}</strong>: {{.Count}}</span>{{end}}
    {{else}}
      <span class="chip">No cryptographic assets detected</span>
    {{end}}
    <span class="chip">Symlinks skipped: {{.Stats.SymlinksSkipped}}</span>
    <span class="chip">Oversize skipped: {{.Stats.FilesSkippedOversize}}</span>
  </div>

  <h2>Cryptographic Findings ({{.TotalFindings}})</h2>
  {{if .Rows}}
  <table>
    <thead>
      <tr>
        <th>Severity</th>
        <th>Location</th>
        <th>Algorithm</th>
        <th>Category</th>
        <th>HNDL Class</th>
        <th>Evidence</th>
        <th>Remediation</th>
      </tr>
    </thead>
    <tbody>
      {{range .Rows}}
      <tr>
        <td><span class="badge {{.BadgeClass}}">{{.Severity}}</span></td>
        <td><code>{{.Location}}</code></td>
        <td><code>{{.Algorithm}}</code></td>
        <td>{{.Category}}</td>
        <td><code>{{.HNDLClass}}</code></td>
        <td><code>{{.Evidence}}</code></td>
        <td>{{.Remediation}}</td>
      </tr>
      {{end}}
    </tbody>
  </table>
  {{else}}
  <p>No cryptographic findings detected in scanned scope. Baseline check passed.</p>
  {{end}}

  <div class="roadmap">
    <strong>Remediation Priorities (NIST FIPS 203 / 204 / 205)</strong>
    <ol>
      <li>Remove committed private keys/keystores, rotate exposed credentials, and retire MD5, SHA-1, RC4, DES/3DES, RSA &lt; 2048, and TLS 1.0/1.1.</li>
      <li>Upgrade external and internal TLS endpoints to TLS 1.3 with hybrid ML-KEM (<code>X25519MLKEM768</code>) to mitigate Harvest-Now-Decrypt-Later exposure.</li>
      <li>Export CycloneDX 1.6 CBOM JSON in CI pipelines and enforce embedded OPA baseline gates on every pull request.</li>
    </ol>
  </div>

  <div class="footer">
    <span>Generated offline by pba-cryptoscan v{{.ToolVersion}} (zero network calls, private key material redacted).</span>
    <span>CycloneDX 1.6 CBOM &amp; Embedded OPA/Rego</span>
  </div>
</div>
</body>
</html>
`))

// RenderHTMLReport renders a self-contained, XSS-safe, offline print-ready HTML audit report.
func RenderHTMLReport(res ScanResult, dec PolicyDecision) (string, error) {
	sevMap := FindingSeverityMap(res, dec)

	catOrder := []string{"private_key", "keystore", "certificate", "tls", "hash", "cipher", "asymmetric", "padding", "pqc"}
	catCounts := make(map[string]int)
	rows := make([]htmlReportRow, 0, len(res.Findings))

	for _, f := range res.Findings {
		catCounts[f.Category]++
		sev := sevMap[f.ID]
		if sev == "" {
			sev = SeverityPass
		}
		ev := f.Evidence
		if f.Redacted {
			ev = RedactedPrivateKeyMarker
		}
		rows = append(rows, htmlReportRow{
			Severity:    string(sev),
			BadgeClass:  statusClass(sev),
			Location:    fmt.Sprintf("%s:%d", f.RelPath, f.Line),
			Algorithm:   f.Algorithm,
			Category:    f.Category,
			HNDLClass:   string(f.HNDLClass),
			Evidence:    ev,
			Remediation: f.Remediation,
		})
	}

	var categories []htmlCategoryCount
	for _, c := range catOrder {
		if n := catCounts[c]; n > 0 {
			categories = append(categories, htmlCategoryCount{Category: c, Count: n})
		}
	}

	data := htmlReportData{
		ToolVersion:   res.ToolVersion,
		TargetName:    res.TargetName,
		Profile:       string(dec.Profile),
		PolicySource:  dec.PolicySource,
		Status:        string(dec.Status),
		StatusClass:   statusClass(dec.Status),
		FailCount:     dec.FailCount,
		WarnCount:     dec.WarnCount,
		PassCount:     dec.PassCount,
		TotalFindings: len(res.Findings),
		Stats:         res.Stats,
		Categories:    categories,
		Rows:          rows,
	}

	var buf bytes.Buffer
	if err := htmlReportTmpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("render HTML audit report: %w", err)
	}
	return buf.String(), nil
}

func statusClass(sev Severity) string {
	switch sev {
	case SeverityFail:
		return "status-fail"
	case SeverityWarn:
		return "status-warn"
	default:
		return "status-pass"
	}
}

func truncateText(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return s[:maxLen]
	}
	return s[:maxLen-3] + "..."
}

func escapeMarkdownInline(s string) string {
	s = strings.ReplaceAll(s, "`", "'")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}

func escapeMarkdownCell(s string) string {
	s = escapeMarkdownInline(s)
	s = strings.ReplaceAll(s, "|", "\\|")
	return s
}
