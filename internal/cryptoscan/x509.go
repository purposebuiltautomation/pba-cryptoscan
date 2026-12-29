package cryptoscan

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

var keystoreExtensions = map[string]bool{
	".p12":      true,
	".pfx":      true,
	".jks":      true,
	".keystore": true,
	".bks":      true,
}

var pemOrCertExtensions = map[string]bool{
	".pem": true,
	".crt": true,
	".cer": true,
	".der": true,
	".key": true,
	".pub": true,
}

// allowedPEMPrivateKeyTypes strictly bounds reported private key PEM block labels
// so malformed headers can never smuggle secret text into evidence outputs.
var allowedPEMPrivateKeyTypes = map[string]string{
	"PRIVATE KEY":           "PRIVATE KEY",
	"RSA PRIVATE KEY":       "RSA PRIVATE KEY",
	"EC PRIVATE KEY":        "EC PRIVATE KEY",
	"DSA PRIVATE KEY":       "DSA PRIVATE KEY",
	"ENCRYPTED PRIVATE KEY": "ENCRYPTED PRIVATE KEY",
	"OPENSSH PRIVATE KEY":   "OPENSSH PRIVATE KEY",
	"PGP PRIVATE KEY BLOCK": "PGP PRIVATE KEY BLOCK",
}

func isKeystoreExtension(ext string) bool {
	return keystoreExtensions[strings.ToLower(ext)]
}

func isPEMOrCertExtension(ext string) bool {
	return pemOrCertExtensions[strings.ToLower(ext)]
}

// buildKeystoreFinding creates a redacted finding for binary keystore artifacts
// without reading or echoing any key material bytes.
func buildKeystoreFinding(relPath string) CryptoFinding {
	ext := strings.ToLower(filepath.Ext(relPath))
	f := CryptoFinding{
		RuleID:       "artifact.keystore.committed",
		RelPath:      relPath,
		Line:         1,
		Language:     "x509",
		Category:     "keystore",
		AssetType:    "related-crypto-material",
		Algorithm:    "KEYSTORE",
		Primitive:    "other",
		HNDLClass:    HNDLImmediateLegacyBreak,
		NISTGuidance: "NIST SP 800-57: Never commit private keystores to source control",
		Remediation:  "Remove keystore from repository, rotate all contained keys/certificates, and inject from Vault or HSM at runtime.",
		Evidence:     fmt.Sprintf("%s binary keystore artifact (%s)", RedactedPrivateKeyMarker, ext),
		Redacted:     true,
	}
	f.ID = ComputeFindingID(f.RelPath, f.Line, f.RuleID, f.Algorithm)
	return f
}

// scanPEMAndX509 parses PEM blocks and raw DER certificates in O(N) time while strictly
// redacting all private key material (never echoing key bytes or non-allowlisted headers).
func scanPEMAndX509(relPath string, data []byte, now time.Time) (findings []CryptoFinding, certsParsed int, privKeys int) {
	if len(data) == 0 {
		return nil, 0, 0
	}

	var decodedAny bool
	rest := data
	currentLine := 1

	for len(rest) > 0 {
		beginIdx := bytes.Index(rest, []byte("-----BEGIN "))
		if beginIdx < 0 {
			break
		}
		currentLine += bytes.Count(rest[:beginIdx], []byte("\n"))
		blockLine := currentLine

		block, next := pem.Decode(rest[beginIdx:])
		if block == nil {
			// Check if an unclosed or malformed private key header is present.
			if headerType, isPriv := extractAllowlistedPrivateKeyHeader(rest[beginIdx:]); isPriv {
				privKeys++
				findings = append(findings, buildPrivateKeyFinding(relPath, blockLine, headerType))
				decodedAny = true
			}
			// Advance past this BEGIN marker incrementally (O(N)).
			advance := beginIdx + len("-----BEGIN ")
			currentLine += bytes.Count(rest[beginIdx:advance], []byte("\n"))
			rest = rest[advance:]
			continue
		}

		decodedAny = true
		blockType := strings.ToUpper(strings.TrimSpace(block.Type))
		consumed := len(rest) - len(next)
		currentLine += bytes.Count(rest[beginIdx:consumed], []byte("\n"))
		rest = next

		// Strictly redact private keys immediately and wipe decoded bytes.
		if strings.Contains(blockType, "PRIVATE KEY") {
			zeroBytes(block.Bytes)
			privKeys++
			findings = append(findings, buildPrivateKeyFinding(relPath, blockLine, sanitizePEMBlockType(blockType)))
			continue
		}

		switch blockType {
		case "CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue
			}
			certsParsed++
			findings = append(findings, findingsFromCertificate(relPath, blockLine, cert, now)...)
		case "PUBLIC KEY", "RSA PUBLIC KEY", "EC PUBLIC KEY":
			if f, ok := findingFromPublicKeyPEM(relPath, blockLine, blockType, block.Bytes); ok {
				findings = append(findings, f)
			}
		}
	}

	// Fallback: try raw DER X.509 certificate for .der/.cer/.crt files without PEM headers.
	if !decodedAny {
		ext := strings.ToLower(filepath.Ext(relPath))
		if ext == ".der" || ext == ".cer" || ext == ".crt" {
			if cert, err := x509.ParseCertificate(data); err == nil {
				certsParsed++
				findings = append(findings, findingsFromCertificate(relPath, 1, cert, now)...)
			}
		}
	}

	return findings, certsParsed, privKeys
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func extractAllowlistedPrivateKeyHeader(slice []byte) (string, bool) {
	lineEnd := bytes.IndexByte(slice, '\n')
	var line string
	if lineEnd >= 0 {
		line = string(slice[:lineEnd])
	} else if len(slice) > 128 {
		line = string(slice[:128])
	} else {
		line = string(slice)
	}
	upper := strings.ToUpper(strings.TrimSpace(line))
	if !strings.Contains(upper, "PRIVATE KEY") {
		return "", false
	}
	trimmed := strings.TrimPrefix(upper, "-----BEGIN ")
	if idx := strings.Index(trimmed, "-----"); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	return sanitizePEMBlockType(trimmed), true
}

// sanitizePEMBlockType maps any PEM private key block label strictly to a fixed allowlist.
func sanitizePEMBlockType(raw string) string {
	key := strings.ToUpper(strings.TrimSpace(raw))
	if canonical, ok := allowedPEMPrivateKeyTypes[key]; ok {
		return canonical
	}
	return "PRIVATE KEY"
}

func buildPrivateKeyFinding(relPath string, line int, blockType string) CryptoFinding {
	safeType := sanitizePEMBlockType(blockType)
	f := CryptoFinding{
		RuleID:       "key.pem.private_committed",
		RelPath:      relPath,
		Line:         line,
		Language:     "x509",
		Category:     "private_key",
		AssetType:    "related-crypto-material",
		Algorithm:    "PRIVATE_KEY",
		Primitive:    "other",
		HNDLClass:    HNDLImmediateLegacyBreak,
		NISTGuidance: "NIST SP 800-57: Private key material must never be committed in source repositories",
		Remediation:  "Remove private key from source control, purge history if exposed, revoke/rotate keypair, and load secrets from Vault/KMS.",
		Evidence:     fmt.Sprintf("%s PEM block type=%s", RedactedPrivateKeyMarker, safeType),
		Redacted:     true,
	}
	f.ID = ComputeFindingID(f.RelPath, f.Line, f.RuleID, f.Algorithm)
	return f
}

func extractSPKIOID(cert *x509.Certificate) string {
	if cert == nil || len(cert.RawSubjectPublicKeyInfo) == 0 {
		return ""
	}
	var spki subjectPublicKeyInfo
	if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki); err != nil {
		return ""
	}
	return spki.Algorithm.Algorithm.String()
}

func findingsFromCertificate(relPath string, line int, cert *x509.Certificate, now time.Time) []CryptoFinding {
	sum := sha256.Sum256(cert.Raw)
	fp := hex.EncodeToString(sum[:])
	spkiOID := extractSPKIOID(cert)
	sigAlg := cert.SignatureAlgorithm.String()

	pubAlgName, keyBits, algoLabel, primitive := inspectPublicKey(cert.PublicKey, cert.PublicKeyAlgorithm)

	meta := &CertMetadata{
		SubjectCN:          cert.Subject.CommonName,
		IssuerCN:           cert.Issuer.CommonName,
		NotBefore:          cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:           cert.NotAfter.UTC().Format(time.RFC3339),
		Expired:            now.After(cert.NotAfter),
		PublicKeyAlgorithm: pubAlgName,
		KeyBits:            keyBits,
		SignatureAlgorithm: sigAlg,
		SHA256Fingerprint:  fp,
		SPKIOID:            spkiOID,
	}

	hndlClass, guidance, remediation := classifyAsymmetric(algoLabel, keyBits)
	upperSig := strings.ToUpper(sigAlg)
	if strings.Contains(upperSig, "MD5") || strings.Contains(upperSig, "SHA1") || meta.Expired {
		hndlClass = HNDLImmediateLegacyBreak
	}

	evidence := fmt.Sprintf("X.509 cert CN=%q alg=%s bits=%d sig=%s expired=%t sha256=%s",
		meta.SubjectCN, pubAlgName, keyBits, sigAlg, meta.Expired, fp[:16])

	certFinding := CryptoFinding{
		RuleID:             "x509.certificate",
		RelPath:            relPath,
		Line:               line,
		Language:           "x509",
		Category:           "certificate",
		AssetType:          "certificate",
		Algorithm:          algoLabel,
		Primitive:          primitive,
		KeyBits:            keyBits,
		SignatureAlgorithm: sigAlg,
		HNDLClass:          hndlClass,
		NISTGuidance:       guidance,
		Remediation:        remediation,
		Evidence:           evidence,
		Certificate:        meta,
	}
	certFinding.ID = ComputeFindingID(certFinding.RelPath, certFinding.Line, certFinding.RuleID, certFinding.Algorithm)

	out := []CryptoFinding{certFinding}

	// Emit an explicit weak-signature finding if signed with MD5 or SHA-1.
	if strings.Contains(upperSig, "MD5") {
		sigF := CryptoFinding{
			RuleID:             "x509.signature.md5",
			RelPath:            relPath,
			Line:               line,
			Language:           "x509",
			Category:           "certificate",
			AssetType:          "algorithm",
			Algorithm:          "MD5",
			Primitive:          "hash",
			SignatureAlgorithm: sigAlg,
			HNDLClass:          HNDLImmediateLegacyBreak,
			NISTGuidance:       "NIST SP 800-131A: MD5 certificate signatures are disallowed; migrate to SHA-256/SHA-384 and plan FIPS 204 (ML-DSA)",
			Remediation:        "Re-issue certificate using SHA-256/SHA-384 signatures and prepare PKI transition to ML-DSA (FIPS 204).",
			Evidence:           fmt.Sprintf("X.509 cert CN=%q weak signature=%s sha256=%s", meta.SubjectCN, sigAlg, fp[:16]),
			Certificate:        meta,
		}
		sigF.ID = ComputeFindingID(sigF.RelPath, sigF.Line, sigF.RuleID, sigF.Algorithm)
		out = append(out, sigF)
	} else if strings.Contains(upperSig, "SHA1") {
		sigF := CryptoFinding{
			RuleID:             "x509.signature.sha1",
			RelPath:            relPath,
			Line:               line,
			Language:           "x509",
			Category:           "certificate",
			AssetType:          "algorithm",
			Algorithm:          "SHA-1",
			Primitive:          "hash",
			SignatureAlgorithm: sigAlg,
			HNDLClass:          HNDLImmediateLegacyBreak,
			NISTGuidance:       "NIST SP 800-131A: SHA-1 certificate signatures are disallowed; migrate to SHA-256/SHA-384 and plan FIPS 204 (ML-DSA)",
			Remediation:        "Re-issue certificate using SHA-256/SHA-384 signatures and prepare PKI transition to ML-DSA (FIPS 204).",
			Evidence:           fmt.Sprintf("X.509 cert CN=%q weak signature=%s sha256=%s", meta.SubjectCN, sigAlg, fp[:16]),
			Certificate:        meta,
		}
		sigF.ID = ComputeFindingID(sigF.RelPath, sigF.Line, sigF.RuleID, sigF.Algorithm)
		out = append(out, sigF)
	}

	return out
}

func findingFromPublicKeyPEM(relPath string, line int, blockType string, derBytes []byte) (CryptoFinding, bool) {
	var pub any
	var err error
	if blockType == "RSA PUBLIC KEY" {
		pub, err = x509.ParsePKCS1PublicKey(derBytes)
	} else {
		pub, err = x509.ParsePKIXPublicKey(derBytes)
	}
	if err != nil {
		return CryptoFinding{}, false
	}
	pubAlgName, keyBits, algoLabel, primitive := inspectPublicKey(pub, x509.UnknownPublicKeyAlgorithm)
	hndlClass, guidance, remediation := classifyAsymmetric(algoLabel, keyBits)
	f := CryptoFinding{
		RuleID:       "x509.public_key",
		RelPath:      relPath,
		Line:         line,
		Language:     "x509",
		Category:     "asymmetric",
		AssetType:    "algorithm",
		Algorithm:    algoLabel,
		Primitive:    primitive,
		KeyBits:      keyBits,
		HNDLClass:    hndlClass,
		NISTGuidance: guidance,
		Remediation:  remediation,
		Evidence:     fmt.Sprintf("PEM public key alg=%s bits=%d", pubAlgName, keyBits),
	}
	f.ID = ComputeFindingID(f.RelPath, f.Line, f.RuleID, f.Algorithm)
	return f, true
}

func inspectPublicKey(pub any, certAlg x509.PublicKeyAlgorithm) (pubAlgName string, keyBits int, algoLabel string, primitive string) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		return "RSA", bits, fmt.Sprintf("RSA-%d", bits), "pke"
	case *ecdsa.PublicKey:
		bits := k.Curve.Params().BitSize
		return "ECDSA", bits, fmt.Sprintf("ECDSA-P%d", bits), "signature"
	case ed25519.PublicKey:
		return "Ed25519", 256, "Ed25519", "signature"
	default:
		if certAlg == x509.DSA {
			return "DSA", 0, "DSA", "signature"
		}
		return "UNKNOWN", 0, "UNKNOWN", "other"
	}
}

func classifyAsymmetric(algoLabel string, keyBits int) (HNDLClass, string, string) {
	if strings.HasPrefix(algoLabel, "RSA") && keyBits > 0 && keyBits < 2048 {
		return HNDLImmediateLegacyBreak,
			"NIST SP 800-131A: RSA keys under 2048 bits are disallowed immediately",
			"Replace RSA < 2048 key immediately with RSA-3072+ or ECDSA P-384 and plan migration to ML-KEM (FIPS 203) / ML-DSA (FIPS 204)."
	}
	if strings.HasPrefix(algoLabel, "RSA") {
		return HNDLAsymmetricMigration,
			"NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA): RSA is vulnerable to Shor's algorithm (HNDL exposure)",
			"Inventory RSA usage for crypto-agility and plan migration to ML-KEM-768/1024 (key exchange) or ML-DSA (signatures)."
	}
	if strings.HasPrefix(algoLabel, "ECDSA") || algoLabel == "Ed25519" {
		return HNDLAsymmetricMigration,
			"NIST FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA): Classical elliptic-curve signatures are vulnerable to Shor's algorithm",
			"Track classical ECC keypairs in CBOM and plan hybrid/PQC migration to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)."
	}
	if algoLabel == "DSA" || algoLabel == "DH" {
		return HNDLAsymmetricMigration,
			"NIST SP 800-131A & FIPS 203/204: Legacy finite-field DSA/DH is deprecated and quantum-vulnerable",
			"Retire DSA/DH and migrate to TLS 1.3 with X25519MLKEM768 (FIPS 203) and ML-DSA (FIPS 204)."
	}
	return HNDLAsymmetricMigration,
		"NIST FIPS 203/204/205: Review asymmetric algorithm for post-quantum migration readiness",
		"Verify algorithm parameters and document PQC migration path."
}
