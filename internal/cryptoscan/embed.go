package cryptoscan

import _ "embed"

// DefaultBaselineRego holds the single authoritative embedded OPA/Rego baseline policy.
//
//go:embed policy/baseline.rego
var DefaultBaselineRego []byte
