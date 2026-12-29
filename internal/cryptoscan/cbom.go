package cryptoscan

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// CBOMDocument models a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM).
type CBOMDocument struct {
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     CBOMMetadata    `json:"metadata"`
	Components   []CBOMComponent `json:"components"`
}

// CBOMMetadata holds tool and target metadata for CycloneDX 1.6.
type CBOMMetadata struct {
	Tools      CBOMTools      `json:"tools"`
	Component  CBOMTargetComp `json:"component"`
	Properties []CBOMProperty `json:"properties,omitempty"`
}

// CBOMTools uses the CycloneDX 1.6 tools.components representation.
type CBOMTools struct {
	Components []CBOMToolComponent `json:"components"`
}

// CBOMToolComponent describes pba-cryptoscan inside CycloneDX metadata.
type CBOMToolComponent struct {
	Type      string `json:"type"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Publisher string `json:"publisher"`
}

// CBOMTargetComp identifies the scanned repository or directory.
type CBOMTargetComp struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

// CBOMComponent represents one cryptographic-asset entry in the CBOM.
type CBOMComponent struct {
	Type             string           `json:"type"`
	BOMRef           string           `json:"bom-ref"`
	Name             string           `json:"name"`
	Description      string           `json:"description,omitempty"`
	CryptoProperties CryptoProperties `json:"cryptoProperties"`
	Properties       []CBOMProperty   `json:"properties,omitempty"`
}

// CryptoProperties conforms to CycloneDX 1.6 cryptographic asset properties.
type CryptoProperties struct {
	AssetType                       string                           `json:"assetType"`
	AlgorithmProperties             *AlgorithmProperties             `json:"algorithmProperties,omitempty"`
	CertificateProperties           *CertificateProperties           `json:"certificateProperties,omitempty"`
	RelatedCryptoMaterialProperties *RelatedCryptoMaterialProperties `json:"relatedCryptoMaterialProperties,omitempty"`
	ProtocolProperties              *ProtocolProperties              `json:"protocolProperties,omitempty"`
	OID                             string                           `json:"oid,omitempty"`
}

// AlgorithmProperties captures algorithm metadata for CycloneDX 1.6.
type AlgorithmProperties struct {
	Primitive                string   `json:"primitive,omitempty"`
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier,omitempty"`
	ExecutionEnvironment     string   `json:"executionEnvironment,omitempty"`
	CryptoFunctions          []string `json:"cryptoFunctions,omitempty"`
	ClassicalSecurityLevel   int      `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumSecurityLevel int      `json:"nistQuantumSecurityLevel"`
}

// CertificateProperties captures non-secret X.509 certificate metadata.
// Note: signatureAlgorithmRef and subjectPublicKeyRef are omitted unless referencing
// actual bom-ref entries; algorithm names are emitted in component properties.
type CertificateProperties struct {
	SubjectName           string `json:"subjectName,omitempty"`
	IssuerName            string `json:"issuerName,omitempty"`
	NotValidBefore        string `json:"notValidBefore,omitempty"`
	NotValidAfter         string `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
	CertificateFormat     string `json:"certificateFormat,omitempty"`
	CertificateExtension  string `json:"certificateExtension,omitempty"`
}

// RelatedCryptoMaterialProperties records redacted private key / keystore observations.
// Uses CycloneDX 1.6 valid enum values ("private-key" | "other").
type RelatedCryptoMaterialProperties struct {
	Type  string `json:"type"`
	State string `json:"state,omitempty"`
}

// ProtocolProperties records TLS/protocol observations.
type ProtocolProperties struct {
	Type    string `json:"type"`
	Version string `json:"version,omitempty"`
}

// CBOMProperty is a CycloneDX name/value extension property.
type CBOMProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// BuildCBOM constructs a deterministic CycloneDX 1.6 CBOM from scan results and OPA decision.
func BuildCBOM(res ScanResult, dec PolicyDecision) CBOMDocument {
	sortedFindings := SortFindings(append([]CryptoFinding(nil), res.Findings...))
	sevMap := FindingSeverityMap(res, dec)

	components := make([]CBOMComponent, 0, len(sortedFindings))
	for _, f := range sortedFindings {
		sev := sevMap[f.ID]
		if sev == "" {
			sev = SeverityPass
		}
		cp := buildCryptoProperties(f)
		props := []CBOMProperty{
			{Name: "pba:risk_profile", Value: string(dec.Profile)},
			{Name: "pba:policy_severity", Value: string(sev)},
			{Name: "pba:hndl_class", Value: string(f.HNDLClass)},
			{Name: "pba:finding_path", Value: fmt.Sprintf("%s:%d", f.RelPath, f.Line)},
			{Name: "pba:rule_id", Value: f.RuleID},
			{Name: "pba:nist_guidance", Value: f.NISTGuidance},
			{Name: "pba:remediation", Value: f.Remediation},
		}
		if f.Certificate != nil {
			if f.Certificate.SHA256Fingerprint != "" {
				props = append(props, CBOMProperty{Name: "pba:cert_sha256", Value: f.Certificate.SHA256Fingerprint})
			}
			if f.Certificate.SignatureAlgorithm != "" {
				props = append(props, CBOMProperty{Name: "pba:cert_signature_algorithm", Value: f.Certificate.SignatureAlgorithm})
			}
			if f.Certificate.PublicKeyAlgorithm != "" {
				props = append(props, CBOMProperty{Name: "pba:cert_public_key_algorithm", Value: f.Algorithm})
			}
			props = append(props, CBOMProperty{Name: "pba:cert_expired", Value: strconv.FormatBool(f.Certificate.Expired)})
		}
		if f.Redacted {
			props = append(props, CBOMProperty{Name: "pba:redacted", Value: "true"})
		}

		desc := f.Evidence
		if f.Redacted {
			desc = RedactedPrivateKeyMarker
		}

		components = append(components, CBOMComponent{
			Type:             "cryptographic-asset",
			BOMRef:           "crypto-" + f.ID,
			Name:             f.Algorithm,
			Description:      desc,
			CryptoProperties: cp,
			Properties:       props,
		})
	}

	doc := CBOMDocument{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: deterministicURNUUID(res.TargetName, string(dec.Profile), dec.PolicySource, string(dec.Status), sortedFindings),
		Version:      1,
		Metadata: CBOMMetadata{
			Tools: CBOMTools{
				Components: []CBOMToolComponent{
					{
						Type:      "application",
						Name:      "pba-cryptoscan",
						Version:   Version,
						Publisher: "PurposeBuiltAutomation",
					},
				},
			},
			Component: CBOMTargetComp{
				Type: "application",
				Name: res.TargetName,
			},
			Properties: []CBOMProperty{
				{Name: "pba:risk_profile", Value: string(dec.Profile)},
				{Name: "pba:policy_source", Value: dec.PolicySource},
				{Name: "pba:policy_status", Value: string(dec.Status)},
				{Name: "pba:fail_count", Value: strconv.Itoa(dec.FailCount)},
				{Name: "pba:warn_count", Value: strconv.Itoa(dec.WarnCount)},
				{Name: "pba:pass_count", Value: strconv.Itoa(dec.PassCount)},
			},
		},
		Components: components,
	}
	return doc
}

// MarshalCBOMJSON renders a deterministic, indented CycloneDX 1.6 CBOM JSON payload.
func MarshalCBOMJSON(res ScanResult, dec PolicyDecision) ([]byte, error) {
	doc := BuildCBOM(res, dec)
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal CycloneDX 1.6 CBOM: %w", err)
	}
	return append(raw, '\n'), nil
}

func buildCryptoProperties(f CryptoFinding) CryptoProperties {
	assetType := f.AssetType
	if assetType == "" {
		assetType = "algorithm"
	}
	cp := CryptoProperties{
		AssetType: assetType,
	}

	switch assetType {
	case "certificate":
		if f.Certificate != nil {
			cp.OID = f.Certificate.SPKIOID
			certExt := strings.TrimPrefix(strings.ToLower(filepath.Ext(f.RelPath)), ".")
			if certExt == "" {
				certExt = "pem"
			}
			cp.CertificateProperties = &CertificateProperties{
				SubjectName:          f.Certificate.SubjectCN,
				IssuerName:           f.Certificate.IssuerCN,
				NotValidBefore:       f.Certificate.NotBefore,
				NotValidAfter:        f.Certificate.NotAfter,
				CertificateFormat:    "X.509",
				CertificateExtension: certExt,
			}
		}
	case "related-crypto-material":
		// CycloneDX 1.6 relatedCryptoMaterialProperties.type allows "private-key", "secret-key", "other", etc.
		matType := "private-key"
		if f.Category == "keystore" {
			matType = "other"
		}
		cp.RelatedCryptoMaterialProperties = &RelatedCryptoMaterialProperties{
			Type:  matType,
			State: "compromised",
		}
	case "protocol":
		cp.ProtocolProperties = &ProtocolProperties{
			Type:    "tls",
			Version: tlsVersionFromAlgorithm(f.Algorithm),
		}
	default:
		paramSet := ""
		if f.KeyBits > 0 {
			paramSet = strconv.Itoa(f.KeyBits)
		}
		cp.AlgorithmProperties = &AlgorithmProperties{
			Primitive:                f.Primitive,
			ParameterSetIdentifier:   paramSet,
			ExecutionEnvironment:     "software-plain-ram",
			CryptoFunctions:          cryptoFunctionsForPrimitive(f.Primitive),
			ClassicalSecurityLevel:   classicalSecurityLevel(f.Algorithm, f.KeyBits),
			NISTQuantumSecurityLevel: nistQuantumSecurityLevel(f.Algorithm),
		}
	}
	return cp
}

func tlsVersionFromAlgorithm(algo string) string {
	switch algo {
	case "TLS-1.0":
		return "1.0"
	case "TLS-1.1":
		return "1.1"
	case "TLS-1.2":
		return "1.2"
	case "TLS-1.3":
		return "1.3"
	default:
		return "unknown"
	}
}

func cryptoFunctionsForPrimitive(primitive string) []string {
	switch primitive {
	case "hash":
		return []string{"digest"}
	case "block-cipher", "stream-cipher", "ae":
		return []string{"encrypt", "decrypt"}
	case "pke":
		return []string{"keygen", "encrypt", "decrypt"}
	case "signature":
		return []string{"keygen", "sign", "verify"}
	case "kem":
		return []string{"keygen", "encapsulate", "decapsulate"}
	case "key-agree":
		return []string{"keyderive"}
	default:
		return []string{"other"}
	}
}

func classicalSecurityLevel(algo string, bits int) int {
	switch {
	case algo == "MD5" || algo == "DES" || algo == "RC4":
		return 0
	case algo == "SHA-1" || algo == "3DES" || algo == "RSA-1024":
		return 80
	case algo == "RSA-2048":
		return 112
	case algo == "RSA-3072" || algo == "ECDSA-P256" || algo == "Ed25519" || algo == "SHA-256" || algo == "AES-128-GCM":
		return 128
	case algo == "RSA-4096" || algo == "ECDSA-P384" || algo == "SHA-384" || algo == "ML-KEM-768" || algo == "X25519MLKEM768" || algo == "ML-DSA" || algo == "ML-DSA-65":
		return 192
	case algo == "AES-256-GCM" || algo == "SHA-512" || algo == "ML-KEM-1024" || algo == "ML-DSA-87" || algo == "SLH-DSA":
		return 256
	case strings.HasPrefix(algo, "RSA") && bits > 0 && bits < 2048:
		return 80
	default:
		return 0
	}
}

func nistQuantumSecurityLevel(algo string) int {
	switch algo {
	case "AES-128-GCM", "SHA-256":
		return 1
	case "SHA-384", "ML-KEM-768", "X25519MLKEM768", "ML-DSA", "ML-DSA-65":
		return 3
	case "AES-256-GCM", "SHA-512", "ML-KEM-1024", "ML-DSA-87", "SLH-DSA":
		return 5
	default:
		return 0
	}
}

func deterministicURNUUID(targetName, profile, policySource, status string, findings []CryptoFinding) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "pba-cryptoscan:%s|%s|%s|%s|%s|", Version, targetName, profile, policySource, status)
	for _, f := range findings {
		_, _ = fmt.Fprintf(h, "%s|%s|%d|%s;", f.ID, f.RelPath, f.Line, f.Algorithm)
	}
	sum := h.Sum(nil)
	// Format first 16 bytes as RFC 4122 version 5 deterministic UUID.
	b := make([]byte, 16)
	copy(b, sum[:16])
	b[6] = (b[6] & 0x0f) | 0x50
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
