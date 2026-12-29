package pba.cryptoscan.baseline_test

import rego.v1

import data.pba.cryptoscan.baseline

test_clean_repo_passes if {
	d := baseline.decision with input as {
		"profile": "nist_commercial",
		"findings": [],
	}
	d.status == "PASS"
	d.fail_count == 0
	d.warn_count == 0
	d.pass_count == 0
}

test_pqc_and_modern_primitives_pass if {
	d := baseline.decision with input as {
		"profile": "nist_commercial",
		"findings": [
			{"id": "1", "rule_id": "pqc.mlkem", "rel_path": "tls.go", "line": 10, "category": "pqc", "algorithm": "X25519MLKEM768", "hndl_class": "quantum_resistant_verified"},
			{"id": "2", "rule_id": "sym.aes256gcm", "rel_path": "enc.go", "line": 20, "category": "cipher", "algorithm": "AES-256-GCM", "hndl_class": "quantum_resistant_verified"},
			{"id": "3", "rule_id": "hash.sha256", "rel_path": "hash.go", "line": 30, "category": "hash", "algorithm": "SHA-256", "hndl_class": "quantum_resistant_verified"},
			{"id": "4", "rule_id": "pqc.mldsa", "rel_path": "sign.go", "line": 40, "category": "pqc", "algorithm": "ML-DSA", "hndl_class": "quantum_resistant_verified"},
			{"id": "5", "rule_id": "pqc.slhdsa", "rel_path": "sign.go", "line": 50, "category": "pqc", "algorithm": "SLH-DSA", "hndl_class": "quantum_resistant_verified"},
			{"id": "6", "rule_id": "sym.aesgcm", "rel_path": "enc2.go", "line": 60, "category": "cipher", "algorithm": "AES-GCM", "hndl_class": "quantum_resistant_verified"},
		],
	}
	d.status == "PASS"
	d.fail_count == 0
	d.warn_count == 0
	d.pass_count == 6
}

test_legacy_blocking_violations_fail if {
	d := baseline.decision with input as {
		"profile": "nist_commercial",
		"findings": [
			{"id": "1", "rule_id": "go.md5", "rel_path": "a.go", "line": 5, "category": "hash", "algorithm": "MD5", "hndl_class": "immediate_legacy_break"},
			{"id": "2", "rule_id": "go.sha1", "rel_path": "b.go", "line": 6, "category": "hash", "algorithm": "SHA-1", "hndl_class": "immediate_legacy_break"},
			{"id": "3", "rule_id": "go.rc4", "rel_path": "c.go", "line": 7, "category": "cipher", "algorithm": "RC4", "hndl_class": "immediate_legacy_break"},
			{"id": "4", "rule_id": "go.3des", "rel_path": "d.go", "line": 8, "category": "cipher", "algorithm": "3DES", "hndl_class": "immediate_legacy_break"},
			{"id": "5", "rule_id": "cert.rsa", "rel_path": "weak.pem", "line": 1, "category": "certificate", "algorithm": "RSA-1024", "key_bits": 1024, "hndl_class": "immediate_legacy_break"},
			{"id": "6", "rule_id": "tls.10", "rel_path": "nginx.conf", "line": 12, "category": "tls", "algorithm": "TLS-1.0", "hndl_class": "immediate_legacy_break"},
			{"id": "7", "rule_id": "key.pem", "rel_path": "server.key", "line": 1, "category": "private_key", "algorithm": "PRIVATE_KEY", "hndl_class": "immediate_legacy_break"},
			{"id": "8", "rule_id": "tls.cipher", "rel_path": "nginx.conf", "line": 13, "category": "tls", "algorithm": "WEAK_TLS_CIPHER", "hndl_class": "immediate_legacy_break"},
		],
	}
	d.status == "FAIL"
	d.fail_count == 8
	d.warn_count == 0
}

test_pqc_migration_warnings_under_nist_commercial if {
	d := baseline.decision with input as {
		"profile": "nist_commercial",
		"findings": [
			{"id": "1", "rule_id": "cert.rsa", "rel_path": "cert.pem", "line": 1, "category": "certificate", "algorithm": "RSA-2048", "key_bits": 2048, "hndl_class": "hndl_asymmetric_migration"},
			{"id": "2", "rule_id": "go.ecdsa", "rel_path": "auth.go", "line": 14, "category": "asymmetric", "algorithm": "ECDSA-P256", "key_bits": 256, "hndl_class": "hndl_asymmetric_migration"},
			{"id": "3", "rule_id": "tls.12", "rel_path": "nginx.conf", "line": 20, "category": "tls", "algorithm": "TLS-1.2", "hndl_class": "hndl_asymmetric_migration"},
			{"id": "4", "rule_id": "go.pkcs1v15", "rel_path": "enc.go", "line": 31, "category": "padding", "algorithm": "PKCS1v15", "hndl_class": "hndl_asymmetric_migration"},
			{"id": "5", "rule_id": "cert.ed25519", "rel_path": "ed.pem", "line": 1, "category": "certificate", "algorithm": "Ed25519", "key_bits": 256, "hndl_class": "hndl_asymmetric_migration"},
		],
	}
	d.status == "WARN"
	d.fail_count == 0
	d.warn_count == 5
}

test_nsa_cnsa2_strict_profile_blocks_non_cnsa2_primitives if {
	d := baseline.decision with input as {
		"profile": "nsa_cnsa2",
		"findings": [
			{"id": "1", "rule_id": "cert.rsa", "rel_path": "cert.pem", "line": 1, "category": "certificate", "algorithm": "RSA-2048", "key_bits": 2048, "hndl_class": "hndl_asymmetric_migration"},
			{"id": "2", "rule_id": "go.ecdsa", "rel_path": "auth.go", "line": 14, "category": "asymmetric", "algorithm": "ECDSA-P256", "key_bits": 256, "hndl_class": "hndl_asymmetric_migration"},
			{"id": "3", "rule_id": "tls.12", "rel_path": "nginx.conf", "line": 20, "category": "tls", "algorithm": "TLS-1.2", "hndl_class": "hndl_asymmetric_migration"},
			{"id": "4", "rule_id": "hash.sha256", "rel_path": "h.go", "line": 8, "category": "hash", "algorithm": "SHA-256", "hndl_class": "quantum_resistant_verified"},
			{"id": "5", "rule_id": "pqc.mlkem768", "rel_path": "k.go", "line": 9, "category": "pqc", "algorithm": "ML-KEM-768", "hndl_class": "quantum_resistant_verified"},
			{"id": "6", "rule_id": "pqc.hybrid", "rel_path": "t.go", "line": 10, "category": "pqc", "algorithm": "X25519MLKEM768", "hndl_class": "quantum_resistant_verified"},
			{"id": "7", "rule_id": "cert.ed25519", "rel_path": "ed.pem", "line": 1, "category": "certificate", "algorithm": "Ed25519", "hndl_class": "hndl_asymmetric_migration"},
			{"id": "8", "rule_id": "cert.rsa", "rel_path": "cert3072.pem", "line": 1, "category": "certificate", "algorithm": "RSA-3072", "key_bits": 3072, "hndl_class": "hndl_asymmetric_migration"},
			{"id": "9", "rule_id": "go.aesgcm", "rel_path": "e.go", "line": 12, "category": "cipher", "algorithm": "AES-GCM", "hndl_class": "quantum_resistant_verified"},
			{"id": "10", "rule_id": "pqc.mlkem1024", "rel_path": "k2.go", "line": 15, "category": "pqc", "algorithm": "ML-KEM-1024", "hndl_class": "quantum_resistant_verified"},
			{"id": "11", "rule_id": "hash.sha384", "rel_path": "h2.go", "line": 16, "category": "hash", "algorithm": "SHA-384", "hndl_class": "quantum_resistant_verified"},
		],
	}
	d.profile == "nsa_cnsa2"
	d.status == "FAIL"
	d.fail_count == 7
	d.warn_count == 2
	d.pass_count == 2
}

test_sha1_signed_rsa2048_cert_fails if {
	d := baseline.decision with input as {
		"profile": "nist_commercial",
		"findings": [
			{
				"id": "1",
				"rule_id": "cert.x509",
				"rel_path": "legacy.crt",
				"line": 1,
				"category": "certificate",
				"algorithm": "RSA-2048",
				"key_bits": 2048,
				"signature_algorithm": "SHA1WithRSA",
				"hndl_class": "immediate_legacy_break",
			},
		],
	}
	d.status == "FAIL"
	d.fail_count == 1
}

test_expired_certificate_fails if {
	d := baseline.decision with input as {
		"profile": "nist_commercial",
		"findings": [
			{
				"id": "1",
				"rule_id": "x509.certificate",
				"rel_path": "expired.pem",
				"line": 1,
				"category": "certificate",
				"algorithm": "RSA-3072",
				"key_bits": 3072,
				"signature_algorithm": "SHA256-RSA",
				"hndl_class": "hndl_asymmetric_migration",
				"certificate": {
					"subject_cn": "expired.example.test",
					"expired": true,
				},
			},
		],
	}
	d.status == "FAIL"
	d.fail_count == 1
	some v in d.violations
	v.reason == "X.509 certificate is expired"
}
