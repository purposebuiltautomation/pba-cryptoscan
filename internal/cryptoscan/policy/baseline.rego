package pba.cryptoscan.baseline

import rego.v1

# Single authoritative baseline policy for pba-cryptoscan v0.1.
# Evaluates static cryptographic, certificate, key-artifact, and TLS findings
# under configurable risk profiles:
#   - nist_commercial (default): NIST SP 800-131A + FIPS 203/204/205 migration readiness
#   - nsa_cnsa2 (strict): NSA CNSA 2.0 transition enforcement (SHA-384/512, ML-KEM-1024, ML-DSA-87)

default effective_profile := "nist_commercial"

effective_profile := p if {
	p := input.profile
	p in {"nist_commercial", "nsa_cnsa2"}
}

# Always-blocking algorithms across all profiles.
legacy_fail_algorithms := {
	"MD5",
	"SHA-1",
	"RC4",
	"DES",
	"3DES",
	"RSA-1024",
	"TLS-1.0",
	"TLS-1.1",
	"WEAK_TLS_CIPHER",
	"INSECURE_TLS_VERIFY",
	"PRIVATE_KEY",
	"KEYSTORE",
}

# Algorithms that trigger PQC / HNDL migration warnings under nist_commercial.
pqc_warn_algorithms := {
	"RSA",
	"RSA-2048",
	"RSA-3072",
	"RSA-4096",
	"ECDSA",
	"ECDSA-P256",
	"ECDSA-P384",
	"Ed25519",
	"DH",
	"DSA",
	"PKCS1v15",
	"TLS-1.2",
}

# Additional algorithms blocked strictly under nsa_cnsa2.
# CNSA 2.0 requires >= 3072-bit RSA / P-384 during transition, TLS 1.3 only,
# SHA-384/SHA-512, AES-256, and ML-KEM-1024 / ML-DSA-87.
cnsa2_extra_fail_algorithms := {
	"RSA",
	"RSA-2048",
	"ECDSA",
	"ECDSA-P256",
	"Ed25519",
	"DH",
	"DSA",
	"PKCS1v15",
	"TLS-1.2",
	"AES-128-GCM",
	"SHA-256",
	"ML-KEM-768",
	"X25519MLKEM768",
}

# Algorithms that require parameter verification under nsa_cnsa2 (PASS under nist_commercial).
cnsa2_verify_warn_algorithms := {
	"AES-GCM",
	"ML-DSA",
	"ML-DSA-65",
}

# Verified quantum-resistant / modern baseline primitives under nist_commercial.
quantum_resistant_algorithms := {
	"AES-256-GCM",
	"AES-GCM",
	"SHA-256",
	"SHA-384",
	"SHA-512",
	"ML-KEM-768",
	"ML-KEM-1024",
	"ML-DSA",
	"ML-DSA-65",
	"ML-DSA-87",
	"SLH-DSA",
	"X25519MLKEM768",
	"TLS-1.3",
}

is_weak_rsa(f) if {
	startswith(object.get(f, "algorithm", ""), "RSA")
	bits := object.get(f, "key_bits", 0)
	is_number(bits)
	bits > 0
	bits < 2048
}

is_cnsa2_weak_rsa(f) if {
	effective_profile == "nsa_cnsa2"
	startswith(object.get(f, "algorithm", ""), "RSA")
	bits := object.get(f, "key_bits", 0)
	is_number(bits)
	bits > 0
	bits < 3072
}

is_weak_cert_signature(f) if {
	sig := upper(object.get(f, "signature_algorithm", ""))
	sig != ""
	contains(sig, "MD5")
}

is_weak_cert_signature(f) if {
	sig := upper(object.get(f, "signature_algorithm", ""))
	sig != ""
	contains(sig, "SHA1")
}

is_expired_cert(f) if {
	cert := object.get(f, "certificate", null)
	is_object(cert)
	object.get(cert, "expired", false) == true
}

is_private_material(f) if {
	object.get(f, "category", "") in {"private_key", "keystore"}
}

is_blocking_finding(f) if {
	object.get(f, "algorithm", "") in legacy_fail_algorithms
}

is_blocking_finding(f) if {
	is_private_material(f)
}

is_blocking_finding(f) if {
	is_weak_rsa(f)
}

is_blocking_finding(f) if {
	is_weak_cert_signature(f)
}

is_blocking_finding(f) if {
	is_expired_cert(f)
}

is_blocking_finding(f) if {
	effective_profile == "nsa_cnsa2"
	object.get(f, "algorithm", "") in cnsa2_extra_fail_algorithms
}

is_blocking_finding(f) if {
	is_cnsa2_weak_rsa(f)
}

is_warning_finding(f) if {
	not is_blocking_finding(f)
	object.get(f, "algorithm", "") in pqc_warn_algorithms
}

is_warning_finding(f) if {
	not is_blocking_finding(f)
	effective_profile == "nsa_cnsa2"
	object.get(f, "algorithm", "") in cnsa2_verify_warn_algorithms
}

is_warning_finding(f) if {
	not is_blocking_finding(f)
	object.get(f, "hndl_class", "") == "hndl_asymmetric_migration"
}

is_pass_finding(f) if {
	not is_blocking_finding(f)
	not is_warning_finding(f)
	object.get(f, "algorithm", "") in quantum_resistant_algorithms
}

is_pass_finding(f) if {
	not is_blocking_finding(f)
	not is_warning_finding(f)
	object.get(f, "hndl_class", "") == "quantum_resistant_verified"
}

fail_reason(f) := "Committed private key or keystore material detected in repository" if {
	is_private_material(f)
} else := "X.509 certificate is expired" if {
	is_expired_cert(f)
} else := "RSA key length below 2048-bit minimum baseline" if {
	is_weak_rsa(f)
} else := "Certificate signed with deprecated MD5 or SHA-1 hash" if {
	is_weak_cert_signature(f)
} else := "Algorithm does not meet NSA CNSA 2.0 minimum baseline (requires SHA-384/512, AES-256, ML-KEM-1024, ML-DSA-87)" if {
	effective_profile == "nsa_cnsa2"
	object.get(f, "algorithm", "") in cnsa2_extra_fail_algorithms
} else := "RSA key length below NSA CNSA 2.0 3072-bit transition minimum" if {
	is_cnsa2_weak_rsa(f)
} else := sprintf("Blocked legacy cryptographic primitive or protocol: %s", [object.get(f, "algorithm", "UNKNOWN")])

warn_reason(f) := "AES-GCM key length not statically verified; confirm 256-bit key for CNSA 2.0 compliance" if {
	effective_profile == "nsa_cnsa2"
	object.get(f, "algorithm", "") == "AES-GCM"
} else := "ML-DSA parameter set below or unverified for CNSA 2.0; confirm ML-DSA-87" if {
	effective_profile == "nsa_cnsa2"
	object.get(f, "algorithm", "") in {"ML-DSA", "ML-DSA-65"}
} else := "TLS 1.2 detected without TLS 1.3 or hybrid ML-KEM (X25519MLKEM768) preference" if {
	object.get(f, "algorithm", "") == "TLS-1.2"
} else := "RSA PKCS#1 v1.5 padding detected; migrate to OAEP/PSS or FIPS 203/204" if {
	object.get(f, "algorithm", "") == "PKCS1v15"
} else := sprintf("Quantum-vulnerable asymmetric primitive (%s) requires FIPS 203/204/205 migration plan", [object.get(f, "algorithm", "UNKNOWN")])

violations contains item if {
	some f in object.get(input, "findings", [])
	is_blocking_finding(f)
	item := {
		"finding_id": object.get(f, "id", ""),
		"rule_id": object.get(f, "rule_id", ""),
		"rel_path": object.get(f, "rel_path", ""),
		"line": object.get(f, "line", 0),
		"algorithm": object.get(f, "algorithm", ""),
		"severity": "FAIL",
		"reason": fail_reason(f),
		"remediation": object.get(f, "remediation", ""),
	}
}

warnings contains item if {
	some f in object.get(input, "findings", [])
	is_warning_finding(f)
	item := {
		"finding_id": object.get(f, "id", ""),
		"rule_id": object.get(f, "rule_id", ""),
		"rel_path": object.get(f, "rel_path", ""),
		"line": object.get(f, "line", 0),
		"algorithm": object.get(f, "algorithm", ""),
		"severity": "WARN",
		"reason": warn_reason(f),
		"remediation": object.get(f, "remediation", ""),
	}
}

passes contains item if {
	some f in object.get(input, "findings", [])
	is_pass_finding(f)
	item := {
		"finding_id": object.get(f, "id", ""),
		"rule_id": object.get(f, "rule_id", ""),
		"rel_path": object.get(f, "rel_path", ""),
		"line": object.get(f, "line", 0),
		"algorithm": object.get(f, "algorithm", ""),
		"severity": "PASS",
		"reason": sprintf("Verified quantum-resistant or modern baseline primitive: %s", [object.get(f, "algorithm", "UNKNOWN")]),
		"remediation": "",
	}
}

status := "FAIL" if {
	count(violations) > 0
} else := "WARN" if {
	count(warnings) > 0
} else := "PASS"

decision := {
	"profile": effective_profile,
	"status": status,
	"fail_count": count(violations),
	"warn_count": count(warnings),
	"pass_count": count(passes),
	"violations": violations,
	"warnings": warnings,
}
