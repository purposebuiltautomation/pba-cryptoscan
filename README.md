# pba-cryptoscan v0.1

Offline, deterministic cryptographic and Post-Quantum Cryptography (PQC) baseline scanner CLI built by PurposeBuiltAutomation.

`pba-cryptoscan` scans source repositories, X.509 certificates, key artifacts, and TLS configurations with zero network calls, zero telemetry, and a single embedded OPA/Rego policy (`nist_commercial` or `nsa_cnsa2`). It emits deterministic CycloneDX 1.6 CBOM JSON, an aligned terminal verdict, a 1-page Executive Markdown summary, and a self-contained offline HTML audit brief.

## Key Capabilities

- **100% Offline & Deterministic:** Single compiled Go binary with embedded OPA/Rego (`baseline.rego`). Identical repositories produce byte-for-byte identical CycloneDX 1.6 CBOM outputs.
- **Real X.509 / PEM Inspection:** Parses `.pem`, `.crt`, `.cer`, `.der`, and `.pub` artifacts with Go `crypto/x509` to report exact key algorithm (`RSA`, `ECDSA`, `Ed25519`), bit length (`1024`, `2048`, `P-256`, `P-384`), signature hash (`SHA1WithRSA`, `SHA256WithRSA`), expiry status, SPKI OID, and public DER SHA-256 fingerprint.
- **Strict Secret Redaction:** Committed private keys (`PRIVATE KEY`, `RSA PRIVATE KEY`, `EC PRIVATE KEY`, `OPENSSH PRIVATE KEY`) and binary keystores (`.p12`, `.pfx`, `.jks`, `.keystore`) are flagged as blocking `FAIL` violations while strictly redacting raw key material (`[REDACTED_PRIVATE_KEY]`).
- **Multi-Language & Config Coverage:** Go (AST-based via `go/parser`), Python, Java, JavaScript/TypeScript, C#/.NET, plus Nginx, Apache, HAProxy, Envoy, YAML, TOML, and JSON TLS directives.
- **Embedded OPA/Rego Policy Engine:** Evaluates findings in-process against `nist_commercial` (default) or `nsa_cnsa2` (strict CNSA 2.0 transition), with optional `--policy <custom.rego>` override.
- **Symlink & Size Containment:** Skips symlinks (no traversal escape outside target root), skips vendor/build folders (`.git`, `node_modules`, `vendor`, `dist`, `build`, `__pycache__`, `.venv`), and enforces bounded file size (`--max-file-bytes`, default 2 MiB).

## Quickstart

Build the standalone binary from this repository:

```bash
go build -o ./bin/pba-cryptoscan ./cmd/pba_cryptoscan
```

Run an offline baseline scan and generate all audit artifacts:

```bash
./bin/pba-cryptoscan scan ./my-service \
  --profile nist_commercial \
  --cbom-out ./out/cbom.cdx.json \
  --md-out ./out/audit-summary.md \
  --html-out ./out/audit-brief.html \
  --json-out ./out/scan-report.json \
  --fail-on fail
```

Run under the stricter NSA CNSA 2.0 transition profile:

```bash
./bin/pba-cryptoscan scan ./my-service --profile nsa_cnsa2 --fail-on fail
```

Override with an organization-specific Rego policy:

```bash
./bin/pba-cryptoscan scan ./my-service --policy ./custom-baseline.rego
```

## Sample Terminal Output

```text
pba-cryptoscan v0.1.0 | Offline Cryptographic & PQC Baseline Scanner
========================================================================
Target:        payments-gateway
Profile:       nist_commercial
Policy Source: embedded:policy/baseline.rego
OPA Verdict:   FAIL (FAIL=3, WARN=2, PASS=2)
Walk Stats:    files=14 certs=2 private_keys=1 symlinks_skipped=0 oversize_skipped=0

Findings (7 total):
SEVERITY  LOCATION                ALGORITHM       CATEGORY     HNDL CLASS                  REMEDIATION
--------  --------                ---------       --------     ----------                  -----------
FAIL      certs/legacy.key:1      PRIVATE_KEY     private_key  immediate_legacy_break      Remove private key from source control, purge history if exposed...
FAIL      certs/weak-1024.pem:1   RSA-1024        certificate  immediate_legacy_break      Replace RSA < 2048 key immediately with RSA-3072+ or ECDSA P-384...
WARN      certs/edge-2048.pem:1   RSA-2048        certificate  hndl_asymmetric_migration   Inventory RSA usage for crypto-agility and plan migration to ML-KEM...
FAIL      config/nginx.conf:4     TLS-1.0         tls          immediate_legacy_break      Disable TLS 1.0/SSLv3 immediately and enforce TLS 1.3 with X25519...
WARN      internal/auth.go:22     ECDSA-P256      asymmetric   hndl_asymmetric_migration   Track classical ECC keypairs in CBOM and plan hybrid/PQC migration...
PASS      internal/crypto.go:18   AES-256-GCM     cipher       quantum_resistant_verified  Ensure 256-bit keys (32 bytes) are provisioned with unique nonces.
PASS      internal/tls.go:14      X25519MLKEM768  pqc          quantum_resistant_verified  No action required.
```

## Sample CycloneDX 1.6 CBOM Output

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:6c92d8f0-4a12-5b88-9c31-1e72c9045a11",
  "version": 1,
  "metadata": {
    "tools": {
      "components": [
        {
          "type": "application",
          "name": "pba-cryptoscan",
          "version": "0.1.0",
          "publisher": "PurposeBuiltAutomation"
        }
      ]
    },
    "component": {
      "type": "application",
      "name": "payments-gateway"
    },
    "properties": [
      { "name": "pba:risk_profile", "value": "nist_commercial" },
      { "name": "pba:policy_status", "value": "FAIL" },
      { "name": "pba:fail_count", "value": "3" },
      { "name": "pba:warn_count", "value": "2" },
      { "name": "pba:pass_count", "value": "2" }
    ]
  },
  "components": [
    {
      "type": "cryptographic-asset",
      "bom-ref": "crypto-8a1f3c2d9b4e1072",
      "name": "RSA-2048",
      "cryptoProperties": {
        "assetType": "certificate",
        "certificateProperties": {
          "subjectName": "api.example.com",
          "issuerName": "Example Root CA",
          "certificateFormat": "X.509",
          "certificateExtension": "pem"
        },
        "oid": "1.2.840.113549.1.1.1"
      },
      "properties": [
        { "name": "pba:risk_profile", "value": "nist_commercial" },
        { "name": "pba:policy_severity", "value": "WARN" },
        { "name": "pba:hndl_class", "value": "hndl_asymmetric_migration" },
        { "name": "pba:finding_path", "value": "certs/edge-2048.pem:1" },
        { "name": "pba:cert_signature_algorithm", "value": "SHA256-RSA" },
        { "name": "pba:cert_public_key_algorithm", "value": "RSA-2048" }
      ]
    }
  ]
}
```

## Custom OPA Policy Example (`--policy`)

Your custom Rego policy must use package `pba.cryptoscan.baseline` and expose a `decision` rule returning `profile`, `status` (`PASS`, `WARN`, or `FAIL`), `fail_count`, `warn_count`, `pass_count`, `violations`, and `warnings`.

```rego
package pba.cryptoscan.baseline

import rego.v1

# Example strict org policy: block any RSA key regardless of length.
violations contains item if {
	some f in object.get(input, "findings", [])
	startswith(object.get(f, "algorithm", ""), "RSA")
	item := {
		"finding_id": f.id,
		"rule_id": f.rule_id,
		"rel_path": f.rel_path,
		"line": f.line,
		"algorithm": f.algorithm,
		"severity": "FAIL",
		"reason": "Organization policy forbids RSA in new repositories",
		"remediation": "Migrate to ML-KEM-768 / ML-DSA (NIST FIPS 203 / 204).",
	}
}

warnings := set()

status := "FAIL" if {
	count(violations) > 0
} else := "PASS"

decision := {
	"profile": object.get(input, "profile", "nist_commercial"),
	"status": status,
	"fail_count": count(violations),
	"warn_count": 0,
	"pass_count": 0,
	"violations": violations,
	"warnings": warnings,
}
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Scan succeeded and satisfied `--fail-on` threshold (`PASS`, or `WARN` under `--fail-on fail`). |
| `1` | CLI usage error, invalid target path, I/O error, or custom policy compilation error. |
| `2` | OPA policy threshold breached (`FAIL` under `--fail-on fail`, or `FAIL`/`WARN` under `--fail-on warn`). |

## Product Boundary: Open CLI vs Sprint vs Enterprise Workbench

| Tier | Scope | Intended Use |
| --- | --- | --- |
| **Open-Source CLI (`pba-cryptoscan`, Apache-2.0)** | Local/CI offline repository scanner, real X.509 parser, CycloneDX 1.6 CBOM JSON, embedded OPA/Rego (`nist_commercial` / `nsa_cnsa2`), 1-page Markdown & HTML audit briefs. | Fast developer self-check, PR gating, and baseline CBOM generation on individual repos. |
| **2-Week PQC Baseline & Hybrid TLS Sprint (Fixed-Scope Engagement)** | Multi-repo + live ingress/cluster CBOM discovery, Mosca/HNDL data-retention prioritization, executive board packet, and first production hybrid TLS (`X25519MLKEM768`) canary cutover. | Security and platform leaders needing an audited baseline and working PQC canary in 10 business days. |
| **Enterprise PQC Migration Workbench (Managed Platform)** | Continuous multi-cluster spoke telemetry (Kubernetes, HAProxy/Envoy ingress, PKI/HSM inventory), Temporal-orchestrated durable migration waves with HITL approval gates, drift detection, and continuous CycloneDX 1.6 audit trails. | Regulated enterprises executing multi-year NIST FIPS 203/204/205 and CNSA 2.0 migration programs across fleets. |
