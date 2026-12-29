package cryptoscan

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type lineRule struct {
	ruleID       string
	symbol       string
	category     string
	assetType    string
	algorithm    string
	primitive    string
	keyBits      int
	hndlClass    HNDLClass
	nistGuidance string
	remediation  string
	pattern      *regexp.Regexp
	bitsGroup    int // optional regex capture group for bit length (e.g., RSA key size)
}

func formatStructuredEvidence(ruleID, symbol string, bits int) string {
	if bits > 0 {
		return fmt.Sprintf("matched rule=%s symbol=%s bits=%d", ruleID, symbol, bits)
	}
	return fmt.Sprintf("matched rule=%s symbol=%s", ruleID, symbol)
}

func makeFinding(relPath string, line int, lang string, r lineRule, bitsOverride int) CryptoFinding {
	algo := r.algorithm
	bits := r.keyBits
	hndl := r.hndlClass
	guidance := r.nistGuidance
	remediation := r.remediation

	if bitsOverride > 0 {
		bits = bitsOverride
		if algo == "RSA" {
			algo = "RSA-" + strconv.Itoa(bits)
			hndl, guidance, remediation = classifyAsymmetric(algo, bits)
		}
	}

	f := CryptoFinding{
		RuleID:       r.ruleID,
		RelPath:      relPath,
		Line:         line,
		Language:     lang,
		Category:     r.category,
		AssetType:    r.assetType,
		Algorithm:    algo,
		Primitive:    r.primitive,
		KeyBits:      bits,
		HNDLClass:    hndl,
		NISTGuidance: guidance,
		Remediation:  remediation,
		Evidence:     formatStructuredEvidence(r.ruleID, r.symbol, bits),
	}
	f.ID = ComputeFindingID(f.RelPath, f.Line, f.RuleID, f.Algorithm)
	return f
}

func detectLanguage(relPath string) string {
	ext := strings.ToLower(filepath.Ext(relPath))
	base := strings.ToLower(filepath.Base(relPath))
	switch ext {
	case ".go":
		return "go"
	case ".py":
		return "python"
	case ".java":
		return "java"
	case ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx":
		return "javascript"
	case ".cs":
		return "csharp"
	case ".conf", ".cfg", ".nginx", ".htaccess", ".yaml", ".yml", ".toml", ".json", ".hcl", ".tf", ".ini":
		return "config"
	}
	if strings.Contains(base, "nginx") || strings.Contains(base, "apache") ||
		strings.Contains(base, "httpd") || strings.Contains(base, "haproxy") ||
		strings.Contains(base, "envoy") {
		return "config"
	}
	return ""
}

// scanGoFile uses go/parser and go/ast for precise, comment-free Go static analysis.
// Never echoes raw source lines into Evidence.
func scanGoFile(relPath string, src []byte) []CryptoFinding {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relPath, src, 0)
	if err != nil {
		return scanWithLineRules(relPath, "go", string(src), goFallbackRules)
	}

	var findings []CryptoFinding
	hasTripleDES := false
	hasDESCall := false
	hasMD5Call := false
	hasSHA1Call := false
	hasRC4Call := false
	hasMLKEMCall := false

	add := func(line int, ruleID, symbol, category, assetType, algo, primitive string, bits int, hndl HNDLClass, guidance, remediation string) {
		f := CryptoFinding{
			RuleID:       ruleID,
			RelPath:      relPath,
			Line:         line,
			Language:     "go",
			Category:     category,
			AssetType:    assetType,
			Algorithm:    algo,
			Primitive:    primitive,
			KeyBits:      bits,
			HNDLClass:    hndl,
			NISTGuidance: guidance,
			Remediation:  remediation,
			Evidence:     formatStructuredEvidence(ruleID, symbol, bits),
		}
		f.ID = ComputeFindingID(f.RelPath, f.Line, f.RuleID, f.Algorithm)
		findings = append(findings, f)
	}

	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkgIdent, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			pkg := pkgIdent.Name
			fn := sel.Sel.Name
			sym := pkg + "." + fn
			line := fset.Position(node.Pos()).Line

			switch sym {
			case "md5.New", "md5.Sum":
				hasMD5Call = true
				add(line, "go.hash.md5", sym, "hash", "algorithm", "MD5", "hash", 128,
					HNDLImmediateLegacyBreak,
					"NIST SP 800-131A: MD5 is cryptographically broken",
					"Replace MD5 with SHA-256 or SHA-384.")
			case "sha1.New", "sha1.Sum":
				hasSHA1Call = true
				add(line, "go.hash.sha1", sym, "hash", "algorithm", "SHA-1", "hash", 160,
					HNDLImmediateLegacyBreak,
					"NIST SP 800-131A: SHA-1 is disallowed for digital signatures and integrity",
					"Replace SHA-1 with SHA-256 or SHA-384.")
			case "des.NewTripleDESCipher":
				hasTripleDES = true
				add(line, "go.cipher.3des", sym, "cipher", "algorithm", "3DES", "block-cipher", 168,
					HNDLImmediateLegacyBreak,
					"NIST SP 800-131A: 3DES is disallowed (Sweet32 64-bit block weakness)",
					"Replace 3DES with AES-256-GCM.")
			case "des.NewCipher":
				hasDESCall = true
				add(line, "go.cipher.des", sym, "cipher", "algorithm", "DES", "block-cipher", 56,
					HNDLImmediateLegacyBreak,
					"NIST SP 800-131A: DES 56-bit key is trivially breakable",
					"Replace DES with AES-256-GCM.")
			case "rc4.NewCipher":
				hasRC4Call = true
				add(line, "go.cipher.rc4", sym, "cipher", "algorithm", "RC4", "stream-cipher", 128,
					HNDLImmediateLegacyBreak,
					"RFC 7465 / NIST: RC4 has severe keystream biases and is prohibited",
					"Replace RC4 with AES-256-GCM or ChaCha20-Poly1305.")
			case "rsa.GenerateKey":
				bits := 0
				if len(node.Args) >= 2 {
					if bl, ok := node.Args[1].(*ast.BasicLit); ok && bl.Kind == token.INT {
						if parsed, err := strconv.Atoi(bl.Value); err == nil {
							bits = parsed
						}
					}
				}
				algo := "RSA"
				if bits > 0 {
					algo = "RSA-" + strconv.Itoa(bits)
				}
				hndl, guidance, rem := classifyAsymmetric(algo, bits)
				add(line, "go.rsa.generate_key", sym, "asymmetric", "algorithm", algo, "pke", bits, hndl, guidance, rem)
			case "rsa.EncryptPKCS1v15", "rsa.DecryptPKCS1v15", "rsa.SignPKCS1v15", "rsa.VerifyPKCS1v15":
				add(line, "go.rsa.pkcs1v15", sym, "padding", "algorithm", "PKCS1v15", "pke", 0,
					HNDLAsymmetricMigration,
					"NIST SP 800-56B / FIPS 203-204: PKCS#1 v1.5 is vulnerable to Bleichenbacher padding oracles and Shor's algorithm",
					"Migrate encryption to RSA-OAEP/ML-KEM (FIPS 203) and signatures to RSA-PSS/ML-DSA (FIPS 204).")
			case "elliptic.P256":
				hndl, guidance, rem := classifyAsymmetric("ECDSA-P256", 256)
				add(line, "go.ecdsa.p256", sym, "asymmetric", "algorithm", "ECDSA-P256", "signature", 256, hndl, guidance, rem)
			case "elliptic.P384":
				hndl, guidance, rem := classifyAsymmetric("ECDSA-P384", 384)
				add(line, "go.ecdsa.p384", sym, "asymmetric", "algorithm", "ECDSA-P384", "signature", 384, hndl, guidance, rem)
			case "cipher.NewGCM":
				// Key length is not statically verified from cipher.NewGCM alone; emit AES-GCM with 0 bits.
				add(line, "go.cipher.aes_gcm", sym, "cipher", "algorithm", "AES-GCM", "ae", 0,
					HNDLQuantumResistantVerify,
					"NIST SP 800-38D / CNSA 2.0: AES-GCM requires 256-bit keys (32 bytes) for 128-bit post-quantum Grover security",
					"Verify 256-bit key (32 bytes) provisioning with unique nonces.")
			case "sha256.New", "sha256.Sum256":
				add(line, "go.hash.sha256", sym, "hash", "algorithm", "SHA-256", "hash", 256,
					HNDLQuantumResistantVerify,
					"NIST FIPS 180-4: SHA-256 meets commercial post-quantum collision resistance baselines",
					"No immediate action for commercial workloads; use SHA-384/SHA-512 for CNSA 2.0.")
			case "sha512.New", "sha512.Sum512", "sha512.New384", "sha512.Sum384":
				algo := "SHA-512"
				bits := 512
				if strings.Contains(fn, "384") {
					algo = "SHA-384"
					bits = 384
				}
				add(line, "go.hash.sha512", sym, "hash", "algorithm", algo, "hash", bits,
					HNDLQuantumResistantVerify,
					"NIST FIPS 180-4 / CNSA 2.0: SHA-384/SHA-512 meets quantum-resistant hash baselines",
					"No action required.")
			case "mlkem.GenerateKey768", "mlkem.NewEncapsulationKey768", "mlkem.NewDecapsulationKey768":
				hasMLKEMCall = true
				add(line, "go.pqc.mlkem768", sym, "pqc", "algorithm", "ML-KEM-768", "kem", 768,
					HNDLQuantumResistantVerify,
					"NIST FIPS 203: ML-KEM-768 is a standardized post-quantum key encapsulation mechanism",
					"Use ML-KEM-1024 if targeting NSA CNSA 2.0.")
			case "mlkem.GenerateKey1024", "mlkem.NewEncapsulationKey1024", "mlkem.NewDecapsulationKey1024":
				hasMLKEMCall = true
				add(line, "go.pqc.mlkem1024", sym, "pqc", "algorithm", "ML-KEM-1024", "kem", 1024,
					HNDLQuantumResistantVerify,
					"NIST FIPS 203 / CNSA 2.0: ML-KEM-1024 satisfies strict post-quantum KEM requirements",
					"No action required.")
			}

		case *ast.SelectorExpr:
			pkgIdent, ok := node.X.(*ast.Ident)
			if !ok {
				return true
			}
			sym := pkgIdent.Name + "." + node.Sel.Name
			line := fset.Position(node.Pos()).Line
			switch sym {
			case "tls.VersionTLS10":
				add(line, "go.tls.version_1_0", sym, "tls", "protocol", "TLS-1.0", "protocol", 0,
					HNDLImmediateLegacyBreak,
					"RFC 8996 / NIST SP 800-52r2: TLS 1.0 is deprecated and disallowed",
					"Upgrade minimum TLS version to TLS 1.3 with hybrid X25519MLKEM768 key exchange.")
			case "tls.VersionTLS11":
				add(line, "go.tls.version_1_1", sym, "tls", "protocol", "TLS-1.1", "protocol", 0,
					HNDLImmediateLegacyBreak,
					"RFC 8996 / NIST SP 800-52r2: TLS 1.1 is deprecated and disallowed",
					"Upgrade minimum TLS version to TLS 1.3 with hybrid X25519MLKEM768 key exchange.")
			case "tls.VersionTLS12":
				// Always emit TLS-1.2 so OPA profile decides WARN (nist_commercial) vs FAIL (nsa_cnsa2).
				add(line, "go.tls.version_1_2", sym, "tls", "protocol", "TLS-1.2", "protocol", 0,
					HNDLAsymmetricMigration,
					"NIST SP 800-52r2 / FIPS 203: TLS 1.2 lacks hybrid post-quantum ML-KEM key exchange",
					"Enforce TLS 1.3 with CurvePreferences prioritizing tls.X25519MLKEM768.")
			case "tls.VersionTLS13":
				add(line, "go.tls.version_1_3", sym, "tls", "protocol", "TLS-1.3", "protocol", 0,
					HNDLQuantumResistantVerify,
					"RFC 8446 / NIST SP 800-52r2: TLS 1.3 supports hybrid post-quantum key exchange",
					"Ensure CurvePreferences includes tls.X25519MLKEM768.")
			case "tls.X25519MLKEM768":
				add(line, "go.pqc.x25519mlkem768", sym, "pqc", "algorithm", "X25519MLKEM768", "kem", 768,
					HNDLQuantumResistantVerify,
					"NIST FIPS 203: Hybrid X25519MLKEM768 protects TLS handshakes against HNDL attacks",
					"No action required for commercial workloads; track CNSA 2.0 ML-KEM-1024 guidance.")
			}

		case *ast.KeyValueExpr:
			keyIdent, ok := node.Key.(*ast.Ident)
			if !ok || keyIdent.Name != "InsecureSkipVerify" {
				return true
			}
			valIdent, ok := node.Value.(*ast.Ident)
			if ok && valIdent.Name == "true" {
				line := fset.Position(node.Pos()).Line
				add(line, "go.tls.insecure_skip_verify", "InsecureSkipVerify:true", "tls", "protocol", "INSECURE_TLS_VERIFY", "protocol", 0,
					HNDLImmediateLegacyBreak,
					"NIST SP 800-52r2: Disabling TLS certificate verification exposes connections to MITM interception",
					"Remove InsecureSkipVerify: true and verify against an explicit trusted CA root pool.")
			}
		}
		return true
	})

	// Check imports for broken or PQC packages when no direct call already recorded them.
	for _, imp := range file.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		line := fset.Position(imp.Pos()).Line
		switch path {
		case "crypto/md5":
			if !hasMD5Call {
				add(line, "go.import.md5", "import:crypto/md5", "hash", "algorithm", "MD5", "hash", 128,
					HNDLImmediateLegacyBreak,
					"NIST SP 800-131A: crypto/md5 is cryptographically broken",
					"Remove crypto/md5 and replace with crypto/sha256 or crypto/sha512.")
			}
		case "crypto/sha1":
			if !hasSHA1Call {
				add(line, "go.import.sha1", "import:crypto/sha1", "hash", "algorithm", "SHA-1", "hash", 160,
					HNDLImmediateLegacyBreak,
					"NIST SP 800-131A: crypto/sha1 is disallowed for security uses",
					"Remove crypto/sha1 and replace with crypto/sha256 or crypto/sha512.")
			}
		case "crypto/des":
			if !hasDESCall && !hasTripleDES {
				add(line, "go.import.des", "import:crypto/des", "cipher", "algorithm", "DES", "block-cipher", 56,
					HNDLImmediateLegacyBreak,
					"NIST SP 800-131A: crypto/des (DES/3DES) is disallowed",
					"Remove crypto/des and replace with AES-256-GCM.")
			}
		case "crypto/rc4":
			if !hasRC4Call {
				add(line, "go.import.rc4", "import:crypto/rc4", "cipher", "algorithm", "RC4", "stream-cipher", 128,
					HNDLImmediateLegacyBreak,
					"RFC 7465: crypto/rc4 is prohibited",
					"Remove crypto/rc4 and replace with AES-256-GCM.")
			}
		case "crypto/dsa":
			hndl, guidance, rem := classifyAsymmetric("DSA", 0)
			add(line, "go.import.dsa", "import:crypto/dsa", "asymmetric", "algorithm", "DSA", "signature", 0, hndl, guidance, rem)
		case "crypto/mlkem":
			if !hasMLKEMCall {
				add(line, "go.import.mlkem", "import:crypto/mlkem", "pqc", "algorithm", "ML-KEM-768", "kem", 768,
					HNDLQuantumResistantVerify,
					"NIST FIPS 203: crypto/mlkem provides standardized post-quantum key encapsulation",
					"Use ML-KEM-1024 if targeting NSA CNSA 2.0.")
			}
		}
	}

	return findings
}

func scanWithLineRules(relPath, lang, content string, rules []lineRule) []CryptoFinding {
	lines := strings.Split(content, "\n")
	var findings []CryptoFinding

	for idx, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || isPureComment(lang, trimmed) {
			continue
		}
		lineNum := idx + 1
		for _, r := range rules {
			matches := r.pattern.FindStringSubmatch(rawLine)
			if matches == nil {
				continue
			}
			bitsOverride := 0
			if r.bitsGroup > 0 && r.bitsGroup < len(matches) && matches[r.bitsGroup] != "" {
				if parsed, err := strconv.Atoi(matches[r.bitsGroup]); err == nil {
					bitsOverride = parsed
				}
			}
			findings = append(findings, makeFinding(relPath, lineNum, lang, r, bitsOverride))
		}
	}
	return findings
}

func isPureComment(lang, trimmed string) bool {
	switch lang {
	case "python":
		return strings.HasPrefix(trimmed, "#")
	case "go", "java", "javascript", "csharp":
		return strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*")
	case "config":
		return strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, ";")
	default:
		return false
	}
}

func stripConfigInlineComment(line string) string {
	// Strip trailing `# ...` comments when preceded by whitespace (preserving values like `#` inside tokens).
	if idx := strings.Index(line, " #"); idx >= 0 {
		return line[:idx]
	}
	if idx := strings.Index(line, "\t#"); idx >= 0 {
		return line[:idx]
	}
	return line
}

func scanConfigFile(relPath, content string) []CryptoFinding {
	lines := strings.Split(content, "\n")
	var findings []CryptoFinding

	for idx, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || isPureComment("config", trimmed) {
			continue
		}
		effectiveLine := stripConfigInlineComment(rawLine)
		lineNum := idx + 1

		// Always emit TLS-1.2 when configured so OPA policy decides WARN vs FAIL under nsa_cnsa2.
		if reTLSProtocolLine.MatchString(effectiveLine) {
			if reTLS10Token.MatchString(effectiveLine) || reSSLv3Token.MatchString(effectiveLine) {
				findings = append(findings, makeFinding(relPath, lineNum, "config", cfgTLS10Rule, 0))
			}
			if reTLS11Token.MatchString(effectiveLine) {
				findings = append(findings, makeFinding(relPath, lineNum, "config", cfgTLS11Rule, 0))
			}
			if reTLS12Token.MatchString(effectiveLine) {
				findings = append(findings, makeFinding(relPath, lineNum, "config", cfgTLS12Rule, 0))
			}
			if reTLS13Token.MatchString(effectiveLine) {
				findings = append(findings, makeFinding(relPath, lineNum, "config", cfgTLS13Rule, 0))
			}
		}

		// Check cipher suite directives for weak static TLS ciphers.
		if reTLSCipherDirective.MatchString(effectiveLine) && reWeakCipherToken.MatchString(effectiveLine) {
			findings = append(findings, makeFinding(relPath, lineNum, "config", cfgWeakCipherRule, 0))
		}

		// Check positive PQC & modern quantum-resistant config directives.
		for _, r := range configExtraRules {
			if r.pattern.MatchString(effectiveLine) {
				findings = append(findings, makeFinding(relPath, lineNum, "config", r, 0))
			}
		}
	}
	return findings
}

var (
	reTLSProtocolLine    = regexp.MustCompile(`(?i)(ssl_protocols|SSLProtocol|tls_min_version|min_tls_version|tls_minimum_protocol_version|ssl-min-ver|ssl-default-bind-options|min_version|minVersion|tls_version|protocols)\b`)
	reTLS10Token         = regexp.MustCompile(`(?i)\b(?:TLSv1\.0|TLS_1_0|TLS1\.0)\b|(?i)\bTLSv1(?:[^.0-9]|$)`)
	reSSLv3Token         = regexp.MustCompile(`(?i)\b(SSLv2|SSLv3)\b`)
	reTLS11Token         = regexp.MustCompile(`(?i)\b(TLSv1\.1|TLS_1_1|TLS1\.1)\b`)
	reTLS12Token         = regexp.MustCompile(`(?i)\b(TLSv1\.2|TLS_1_2|TLS1\.2)\b`)
	reTLS13Token         = regexp.MustCompile(`(?i)\b(TLSv1\.3|TLS_1_3|TLS1\.3)\b`)
	reTLSCipherDirective = regexp.MustCompile(`(?i)(ssl_ciphers|SSLCipherSuite|cipher_suites|ciphers|ssl-default-bind-ciphers)\b`)
	reWeakCipherToken    = regexp.MustCompile(`(?i)(?:^|[^!])\b(?:EXPORT|NULL|ANON|aNULL|eNULL|ADH|AECDH|RC4|DES|3DES|MD5|CBC[_-]SHA)\b`)
)

var (
	cfgTLS10Rule = lineRule{
		ruleID:       "config.tls.version_1_0",
		symbol:       "tls_protocol:TLSv1.0",
		category:     "tls",
		assetType:    "protocol",
		algorithm:    "TLS-1.0",
		primitive:    "protocol",
		hndlClass:    HNDLImmediateLegacyBreak,
		nistGuidance: "RFC 8996 / NIST SP 800-52r2: TLS 1.0 and SSLv3 are disallowed",
		remediation:  "Disable TLS 1.0/SSLv3 immediately and enforce TLS 1.3 with X25519MLKEM768.",
	}
	cfgTLS11Rule = lineRule{
		ruleID:       "config.tls.version_1_1",
		symbol:       "tls_protocol:TLSv1.1",
		category:     "tls",
		assetType:    "protocol",
		algorithm:    "TLS-1.1",
		primitive:    "protocol",
		hndlClass:    HNDLImmediateLegacyBreak,
		nistGuidance: "RFC 8996 / NIST SP 800-52r2: TLS 1.1 is disallowed",
		remediation:  "Disable TLS 1.1 immediately and enforce TLS 1.3 with X25519MLKEM768.",
	}
	cfgTLS12Rule = lineRule{
		ruleID:       "config.tls.version_1_2",
		symbol:       "tls_protocol:TLSv1.2",
		category:     "tls",
		assetType:    "protocol",
		algorithm:    "TLS-1.2",
		primitive:    "protocol",
		hndlClass:    HNDLAsymmetricMigration,
		nistGuidance: "NIST SP 800-52r2 / FIPS 203: TLS 1.2 lacks hybrid post-quantum ML-KEM key exchange",
		remediation:  "Enforce TLSv1.3 and configure hybrid group X25519MLKEM768.",
	}
	cfgTLS13Rule = lineRule{
		ruleID:       "config.tls.version_1_3",
		symbol:       "tls_protocol:TLSv1.3",
		category:     "tls",
		assetType:    "protocol",
		algorithm:    "TLS-1.3",
		primitive:    "protocol",
		hndlClass:    HNDLQuantumResistantVerify,
		nistGuidance: "RFC 8446 / NIST SP 800-52r2: TLS 1.3 enables hybrid post-quantum key exchange",
		remediation:  "Pair TLS 1.3 with X25519MLKEM768 curve/group preference.",
	}
	cfgWeakCipherRule = lineRule{
		ruleID:       "config.tls.weak_cipher",
		symbol:       "tls_cipher:weak_suite",
		category:     "tls",
		assetType:    "algorithm",
		algorithm:    "WEAK_TLS_CIPHER",
		primitive:    "block-cipher",
		hndlClass:    HNDLImmediateLegacyBreak,
		nistGuidance: "NIST SP 800-52r2: EXPORT, NULL, ANON, RC4, DES/3DES, MD5, and CBC-SHA cipher suites are disallowed",
		remediation:  "Restrict TLS ciphers to AEAD suites (TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256).",
	}
)

var configExtraRules = []lineRule{
	{
		ruleID:       "config.pqc.x25519mlkem768",
		symbol:       "X25519MLKEM768",
		category:     "pqc",
		assetType:    "algorithm",
		algorithm:    "X25519MLKEM768",
		primitive:    "kem",
		keyBits:      768,
		hndlClass:    HNDLQuantumResistantVerify,
		nistGuidance: "NIST FIPS 203: Hybrid X25519MLKEM768 protects TLS sessions against HNDL",
		remediation:  "No action required for commercial workloads; track CNSA 2.0 ML-KEM-1024 guidance.",
		pattern:      regexp.MustCompile(`(?i)\bX25519MLKEM768\b`),
	},
	{
		ruleID:       "config.pqc.mlkem768",
		symbol:       "ML-KEM-768",
		category:     "pqc",
		assetType:    "algorithm",
		algorithm:    "ML-KEM-768",
		primitive:    "kem",
		keyBits:      768,
		hndlClass:    HNDLQuantumResistantVerify,
		nistGuidance: "NIST FIPS 203: ML-KEM-768 standardized post-quantum key encapsulation",
		remediation:  "Use ML-KEM-1024 if targeting NSA CNSA 2.0.",
		pattern:      regexp.MustCompile(`(?i)\bML-KEM-768\b`),
	},
	{
		ruleID:       "config.pqc.mlkem1024",
		symbol:       "ML-KEM-1024",
		category:     "pqc",
		assetType:    "algorithm",
		algorithm:    "ML-KEM-1024",
		primitive:    "kem",
		keyBits:      1024,
		hndlClass:    HNDLQuantumResistantVerify,
		nistGuidance: "NIST FIPS 203 / CNSA 2.0: ML-KEM-1024 satisfies strict post-quantum KEM requirements",
		remediation:  "No action required.",
		pattern:      regexp.MustCompile(`(?i)\bML-KEM-1024\b`),
	},
	{
		ruleID:       "config.pqc.mldsa87",
		symbol:       "ML-DSA-87",
		category:     "pqc",
		assetType:    "algorithm",
		algorithm:    "ML-DSA-87",
		primitive:    "signature",
		hndlClass:    HNDLQuantumResistantVerify,
		nistGuidance: "NIST FIPS 204 / CNSA 2.0: ML-DSA-87 satisfies strict post-quantum signature requirements",
		remediation:  "No action required.",
		pattern:      regexp.MustCompile(`(?i)\bML-DSA-87\b`),
	},
	{
		ruleID:       "config.pqc.mldsa",
		symbol:       "ML-DSA",
		category:     "pqc",
		assetType:    "algorithm",
		algorithm:    "ML-DSA",
		primitive:    "signature",
		hndlClass:    HNDLQuantumResistantVerify,
		nistGuidance: "NIST FIPS 204: ML-DSA standardized post-quantum digital signature",
		remediation:  "Use ML-DSA-87 if targeting NSA CNSA 2.0.",
		pattern:      regexp.MustCompile(`(?i)\bML-DSA(?:-(?:44|65))?\b`),
	},
	{
		ruleID:       "config.pqc.slhdsa",
		symbol:       "SLH-DSA",
		category:     "pqc",
		assetType:    "algorithm",
		algorithm:    "SLH-DSA",
		primitive:    "signature",
		hndlClass:    HNDLQuantumResistantVerify,
		nistGuidance: "NIST FIPS 205: SLH-DSA stateless hash-based post-quantum signature",
		remediation:  "No action required.",
		pattern:      regexp.MustCompile(`(?i)\bSLH-DSA\b`),
	},
	{
		ruleID:       "config.cipher.aes256gcm",
		symbol:       "AES-256-GCM",
		category:     "cipher",
		assetType:    "algorithm",
		algorithm:    "AES-256-GCM",
		primitive:    "ae",
		keyBits:      256,
		hndlClass:    HNDLQuantumResistantVerify,
		nistGuidance: "NIST SP 800-38D / CNSA 2.0: AES-256-GCM provides 128-bit post-quantum symmetric security",
		remediation:  "No action required.",
		pattern:      regexp.MustCompile(`(?i)\b(TLS_AES_256_GCM_SHA384|AES-256-GCM|AES256-GCM)\b`),
	},
}

var goFallbackRules = []lineRule{
	{
		ruleID: "go.hash.md5", symbol: "crypto/md5", category: "hash", assetType: "algorithm", algorithm: "MD5", primitive: "hash", keyBits: 128,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "NIST SP 800-131A: MD5 is broken", remediation: "Replace MD5 with SHA-256 or SHA-384.",
		pattern: regexp.MustCompile(`\b(?:crypto/md5|md5\.(?:New|Sum))\b`),
	},
	{
		ruleID: "go.hash.sha1", symbol: "crypto/sha1", category: "hash", assetType: "algorithm", algorithm: "SHA-1", primitive: "hash", keyBits: 160,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "NIST SP 800-131A: SHA-1 is disallowed", remediation: "Replace SHA-1 with SHA-256 or SHA-384.",
		pattern: regexp.MustCompile(`\b(?:crypto/sha1|sha1\.(?:New|Sum))\b`),
	},
}

var pythonRules = []lineRule{
	{
		ruleID: "python.hash.md5", symbol: "hashlib.md5", category: "hash", assetType: "algorithm", algorithm: "MD5", primitive: "hash", keyBits: 128,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "NIST SP 800-131A: MD5 is cryptographically broken", remediation: "Replace hashlib.md5 with hashlib.sha256 or hashlib.sha384.",
		pattern: regexp.MustCompile(`\b(?:hashlib\.md5|Crypto\.Hash\.MD5|hashes\.MD5)\b`),
	},
	{
		ruleID: "python.hash.sha1", symbol: "hashlib.sha1", category: "hash", assetType: "algorithm", algorithm: "SHA-1", primitive: "hash", keyBits: 160,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "NIST SP 800-131A: SHA-1 is disallowed for security uses", remediation: "Replace hashlib.sha1 with hashlib.sha256 or hashlib.sha384.",
		pattern: regexp.MustCompile(`\b(?:hashlib\.sha1|Crypto\.Hash\.SHA1|hashes\.SHA1)\b`),
	},
	{
		ruleID: "python.cipher.3des", symbol: "DES3", category: "cipher", assetType: "algorithm", algorithm: "3DES", primitive: "block-cipher", keyBits: 168,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "NIST SP 800-131A: 3DES is disallowed", remediation: "Replace DES3/TripleDES with AESGCM (256-bit key).",
		pattern: regexp.MustCompile(`\b(?:Crypto\.Cipher\.DES3|algorithms\.TripleDES|DES3\.new)\b`),
	},
	{
		ruleID: "python.cipher.des", symbol: "DES.new", category: "cipher", assetType: "algorithm", algorithm: "DES", primitive: "block-cipher", keyBits: 56,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "NIST SP 800-131A: DES is disallowed", remediation: "Replace DES with AESGCM (256-bit key).",
		pattern: regexp.MustCompile(`\b(?:Crypto\.Cipher\.DES\b|DES\.new\s*\()`),
	},
	{
		ruleID: "python.cipher.rc4", symbol: "ARC4", category: "cipher", assetType: "algorithm", algorithm: "RC4", primitive: "stream-cipher", keyBits: 128,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "RFC 7465: RC4/ARC4 is prohibited", remediation: "Replace ARC4 with AESGCM (256-bit key).",
		pattern: regexp.MustCompile(`\b(?:Crypto\.Cipher\.ARC4|algorithms\.ARC4|ARC4\.new)\b`),
	},
	{
		ruleID: "python.rsa.generate_key", symbol: "rsa.generate_private_key", category: "asymmetric", assetType: "algorithm", algorithm: "RSA", primitive: "pke",
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST FIPS 203/204: RSA is quantum-vulnerable (Shor's algorithm)", remediation: "Ensure RSA >= 3072 during transition and plan migration to ML-KEM/ML-DSA.",
		pattern:   regexp.MustCompile(`rsa\.generate_private_key\((?:[^)]*?key_size\s*=\s*(\d+))?`),
		bitsGroup: 1,
	},
	{
		ruleID: "python.ecdsa.p256", symbol: "ec.SECP256R1", category: "asymmetric", assetType: "algorithm", algorithm: "ECDSA-P256", primitive: "signature", keyBits: 256,
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST FIPS 204: Classical ECDSA P-256 is quantum-vulnerable", remediation: "Inventory ECC usage and plan migration to ML-DSA (FIPS 204).",
		pattern: regexp.MustCompile(`\bec\.SECP256R1\b`),
	},
	{
		ruleID: "python.ecdsa.p384", symbol: "ec.SECP384R1", category: "asymmetric", assetType: "algorithm", algorithm: "ECDSA-P384", primitive: "signature", keyBits: 384,
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST FIPS 204: Classical ECDSA P-384 is quantum-vulnerable", remediation: "Inventory ECC usage and plan migration to ML-DSA (FIPS 204).",
		pattern: regexp.MustCompile(`\bec\.SECP384R1\b`),
	},
	{
		ruleID: "python.dsa", symbol: "dsa.generate_private_key", category: "asymmetric", assetType: "algorithm", algorithm: "DSA", primitive: "signature",
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST SP 800-131A / FIPS 204: DSA is deprecated and quantum-vulnerable", remediation: "Migrate DSA signatures to ML-DSA (FIPS 204).",
		pattern: regexp.MustCompile(`\bdsa\.generate_private_key\b`),
	},
	{
		ruleID: "python.dh", symbol: "dh.generate_parameters", category: "asymmetric", assetType: "algorithm", algorithm: "DH", primitive: "key-agree",
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST FIPS 203: Classical Diffie-Hellman is vulnerable to HNDL", remediation: "Migrate key exchange to ML-KEM-768/1024 (FIPS 203).",
		pattern: regexp.MustCompile(`\bdh\.generate_parameters\b`),
	},
	{
		ruleID: "python.rsa.pkcs1v15", symbol: "padding.PKCS1v15", category: "padding", assetType: "algorithm", algorithm: "PKCS1v15", primitive: "pke",
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST SP 800-56B: PKCS#1 v1.5 padding is legacy and error-prone", remediation: "Replace PKCS1v15 with OAEP/PSS and plan FIPS 203/204 migration.",
		pattern: regexp.MustCompile(`\b(?:padding\.)?PKCS1v15\b`),
	},
	{
		ruleID: "python.tls.version_1_1", symbol: "ssl.PROTOCOL_TLSv1_1", category: "tls", assetType: "protocol", algorithm: "TLS-1.1", primitive: "protocol",
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "RFC 8996: TLS 1.1 is deprecated and disallowed", remediation: "Set minimum_version = ssl.TLSVersion.TLSv1_3.",
		pattern: regexp.MustCompile(`\b(?:ssl\.PROTOCOL_TLSv1_1|TLSVersion\.TLSv1_1)\b`),
	},
	{
		ruleID: "python.tls.version_1_0", symbol: "ssl.PROTOCOL_TLSv1", category: "tls", assetType: "protocol", algorithm: "TLS-1.0", primitive: "protocol",
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "RFC 8996: TLS 1.0 is deprecated and disallowed", remediation: "Set minimum_version = ssl.TLSVersion.TLSv1_3.",
		pattern: regexp.MustCompile(`\b(?:ssl\.PROTOCOL_TLSv1|TLSVersion\.TLSv1)\b`),
	},
	{
		ruleID: "python.tls.version_1_2", symbol: "ssl.PROTOCOL_TLSv1_2", category: "tls", assetType: "protocol", algorithm: "TLS-1.2", primitive: "protocol",
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST SP 800-52r2 / FIPS 203: TLS 1.2 lacks hybrid ML-KEM support", remediation: "Upgrade minimum_version to ssl.TLSVersion.TLSv1_3 with hybrid ML-KEM.",
		pattern: regexp.MustCompile(`\b(?:ssl\.PROTOCOL_TLSv1_2|TLSVersion\.TLSv1_2)\b`),
	},
	{
		ruleID: "python.tls.version_1_3", symbol: "TLSVersion.TLSv1_3", category: "tls", assetType: "protocol", algorithm: "TLS-1.3", primitive: "protocol",
		hndlClass: HNDLQuantumResistantVerify, nistGuidance: "RFC 8446: TLS 1.3 supports hybrid post-quantum key exchange", remediation: "No action required.",
		pattern: regexp.MustCompile(`\bTLSVersion\.TLSv1_3\b`),
	},
	{
		ruleID: "python.hash.sha256", symbol: "hashlib.sha256", category: "hash", assetType: "algorithm", algorithm: "SHA-256", primitive: "hash", keyBits: 256,
		hndlClass: HNDLQuantumResistantVerify, nistGuidance: "NIST FIPS 180-4: SHA-256 meets commercial post-quantum hash baseline", remediation: "No immediate action for commercial workloads; use SHA-384/SHA-512 for CNSA 2.0.",
		pattern: regexp.MustCompile(`\bhashlib\.sha256\b`),
	},
	{
		ruleID: "python.hash.sha384", symbol: "hashlib.sha384", category: "hash", assetType: "algorithm", algorithm: "SHA-384", primitive: "hash", keyBits: 384,
		hndlClass: HNDLQuantumResistantVerify, nistGuidance: "NIST FIPS 180-4 / CNSA 2.0: SHA-384 meets quantum-resistant hash baseline", remediation: "No action required.",
		pattern: regexp.MustCompile(`\bhashlib\.sha384\b`),
	},
	{
		ruleID: "python.hash.sha512", symbol: "hashlib.sha512", category: "hash", assetType: "algorithm", algorithm: "SHA-512", primitive: "hash", keyBits: 512,
		hndlClass: HNDLQuantumResistantVerify, nistGuidance: "NIST FIPS 180-4 / CNSA 2.0: SHA-512 meets quantum-resistant hash baseline", remediation: "No action required.",
		pattern: regexp.MustCompile(`\bhashlib\.sha512\b`),
	},
	{
		ruleID: "python.cipher.aesgcm", symbol: "AESGCM", category: "cipher", assetType: "algorithm", algorithm: "AES-GCM", primitive: "ae", keyBits: 0,
		hndlClass: HNDLQuantumResistantVerify, nistGuidance: "NIST SP 800-38D: AES-GCM requires 256-bit keys for post-quantum Grover security", remediation: "Verify 256-bit key (32 bytes) provisioning.",
		pattern: regexp.MustCompile(`\bAESGCM\b`),
	},
}

var javaRules = []lineRule{
	{
		ruleID: "java.hash.md5", symbol: "MessageDigest.getInstance(MD5)", category: "hash", assetType: "algorithm", algorithm: "MD5", primitive: "hash", keyBits: 128,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "NIST SP 800-131A: MD5 is cryptographically broken", remediation: "Use MessageDigest.getInstance(\"SHA-256\") or \"SHA-384\".",
		pattern: regexp.MustCompile(`MessageDigest\.getInstance\(\s*"MD5"\s*\)`),
	},
	{
		ruleID: "java.hash.sha1", symbol: "MessageDigest.getInstance(SHA-1)", category: "hash", assetType: "algorithm", algorithm: "SHA-1", primitive: "hash", keyBits: 160,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "NIST SP 800-131A: SHA-1 is disallowed", remediation: "Use MessageDigest.getInstance(\"SHA-256\") or \"SHA-384\".",
		pattern: regexp.MustCompile(`MessageDigest\.getInstance\(\s*"SHA-?1"\s*\)`),
	},
	{
		ruleID: "java.cipher.3des", symbol: "Cipher.getInstance(DESede)", category: "cipher", assetType: "algorithm", algorithm: "3DES", primitive: "block-cipher", keyBits: 168,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "NIST SP 800-131A: 3DES/DESede is disallowed", remediation: "Replace DESede with AES/GCM/NoPadding (256-bit key).",
		pattern: regexp.MustCompile(`Cipher\.getInstance\(\s*"DESede(?:/[^"]*)?"\s*\)`),
	},
	{
		ruleID: "java.cipher.des", symbol: "Cipher.getInstance(DES)", category: "cipher", assetType: "algorithm", algorithm: "DES", primitive: "block-cipher", keyBits: 56,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "NIST SP 800-131A: DES is disallowed", remediation: "Replace DES with AES/GCM/NoPadding (256-bit key).",
		pattern: regexp.MustCompile(`Cipher\.getInstance\(\s*"DES(?:/[^"]*)?"\s*\)`),
	},
	{
		ruleID: "java.cipher.rc4", symbol: "Cipher.getInstance(RC4)", category: "cipher", assetType: "algorithm", algorithm: "RC4", primitive: "stream-cipher", keyBits: 128,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "RFC 7465: RC4 is prohibited", remediation: "Replace RC4 with AES/GCM/NoPadding (256-bit key).",
		pattern: regexp.MustCompile(`Cipher\.getInstance\(\s*"(?:RC4|ARCFOUR)"\s*\)`),
	},
	{
		ruleID: "java.rsa.pkcs1v15", symbol: "Cipher.getInstance(RSA/PKCS1Padding)", category: "padding", assetType: "algorithm", algorithm: "PKCS1v15", primitive: "pke",
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST SP 800-56B: RSA/ECB/PKCS1Padding is vulnerable to padding oracles and Shor's algorithm", remediation: "Migrate to RSA/ECB/OAEPWithSHA-256AndMGF1Padding and plan ML-KEM (FIPS 203).",
		pattern: regexp.MustCompile(`Cipher\.getInstance\(\s*"RSA/[^"]*PKCS1Padding"\s*\)`),
	},
	{
		ruleID: "java.rsa.keygen", symbol: "KeyPairGenerator.getInstance(RSA)", category: "asymmetric", assetType: "algorithm", algorithm: "RSA", primitive: "pke",
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST FIPS 203/204: RSA is quantum-vulnerable", remediation: "Inventory RSA usage and plan migration to ML-KEM / ML-DSA (JDK 24+ FIPS 203/204).",
		pattern:   regexp.MustCompile(`KeyPairGenerator\.getInstance\(\s*"RSA"\s*\)(?:.*?initialize\(\s*(\d+)\s*\))?`),
		bitsGroup: 1,
	},
	{
		ruleID: "java.ec.keygen", symbol: "KeyPairGenerator.getInstance(EC)", category: "asymmetric", assetType: "algorithm", algorithm: "ECDSA", primitive: "signature",
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST FIPS 204: Classical EC keys are quantum-vulnerable", remediation: "Plan migration to ML-DSA (FIPS 204).",
		pattern: regexp.MustCompile(`KeyPairGenerator\.getInstance\(\s*"EC"\s*\)`),
	},
	{
		ruleID: "java.dsa.keygen", symbol: "KeyPairGenerator.getInstance(DSA)", category: "asymmetric", assetType: "algorithm", algorithm: "DSA", primitive: "signature",
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST SP 800-131A / FIPS 204: DSA is deprecated and quantum-vulnerable", remediation: "Replace DSA with ML-DSA (FIPS 204).",
		pattern: regexp.MustCompile(`KeyPairGenerator\.getInstance\(\s*"DSA"\s*\)`),
	},
	{
		ruleID: "java.tls.version_1_0", symbol: "SSLContext.getInstance(TLSv1)", category: "tls", assetType: "protocol", algorithm: "TLS-1.0", primitive: "protocol",
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "RFC 8996: TLSv1 is disallowed", remediation: "Upgrade to SSLContext.getInstance(\"TLSv1.3\").",
		pattern: regexp.MustCompile(`SSLContext\.getInstance\(\s*"TLSv1(?:\.0)?"\s*\)`),
	},
	{
		ruleID: "java.tls.version_1_1", symbol: "SSLContext.getInstance(TLSv1.1)", category: "tls", assetType: "protocol", algorithm: "TLS-1.1", primitive: "protocol",
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "RFC 8996: TLSv1.1 is disallowed", remediation: "Upgrade to SSLContext.getInstance(\"TLSv1.3\").",
		pattern: regexp.MustCompile(`SSLContext\.getInstance\(\s*"TLSv1\.1"\s*\)`),
	},
	{
		ruleID: "java.tls.version_1_2", symbol: "SSLContext.getInstance(TLSv1.2)", category: "tls", assetType: "protocol", algorithm: "TLS-1.2", primitive: "protocol",
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST SP 800-52r2 / FIPS 203: TLS 1.2 lacks hybrid ML-KEM support", remediation: "Upgrade to SSLContext.getInstance(\"TLSv1.3\") with X25519MLKEM768.",
		pattern: regexp.MustCompile(`SSLContext\.getInstance\(\s*"TLSv1\.2"\s*\)`),
	},
	{
		ruleID: "java.tls.version_1_3", symbol: "SSLContext.getInstance(TLSv1.3)", category: "tls", assetType: "protocol", algorithm: "TLS-1.3", primitive: "protocol",
		hndlClass: HNDLQuantumResistantVerify, nistGuidance: "RFC 8446: TLS 1.3 supports hybrid post-quantum key exchange", remediation: "No action required.",
		pattern: regexp.MustCompile(`SSLContext\.getInstance\(\s*"TLSv1\.3"\s*\)`),
	},
	{
		ruleID: "java.hash.sha256", symbol: "MessageDigest.getInstance(SHA-256)", category: "hash", assetType: "algorithm", algorithm: "SHA-256", primitive: "hash", keyBits: 256,
		hndlClass: HNDLQuantumResistantVerify, nistGuidance: "NIST FIPS 180-4: SHA-256 meets commercial post-quantum hash baseline", remediation: "No immediate action for commercial workloads; use SHA-384/SHA-512 for CNSA 2.0.",
		pattern: regexp.MustCompile(`MessageDigest\.getInstance\(\s*"SHA-256"\s*\)`),
	},
	{
		ruleID: "java.cipher.aesgcm", symbol: "Cipher.getInstance(AES/GCM/NoPadding)", category: "cipher", assetType: "algorithm", algorithm: "AES-GCM", primitive: "ae", keyBits: 0,
		hndlClass: HNDLQuantumResistantVerify, nistGuidance: "NIST SP 800-38D: AES/GCM/NoPadding requires 256-bit keys for post-quantum symmetric baseline", remediation: "Verify 256-bit key size provisioning.",
		pattern: regexp.MustCompile(`Cipher\.getInstance\(\s*"AES/GCM/NoPadding"\s*\)`),
	},
}

var jsRules = []lineRule{
	{
		ruleID: "js.hash.md5", symbol: "createHash(md5)", category: "hash", assetType: "algorithm", algorithm: "MD5", primitive: "hash", keyBits: 128,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "NIST SP 800-131A: MD5 is cryptographically broken", remediation: "Replace createHash('md5') with createHash('sha256') or 'sha384'.",
		pattern: regexp.MustCompile(`createHash\(\s*['"]md5['"]\s*\)`),
	},
	{
		ruleID: "js.hash.sha1", symbol: "createHash(sha1)", category: "hash", assetType: "algorithm", algorithm: "SHA-1", primitive: "hash", keyBits: 160,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "NIST SP 800-131A: SHA-1 is disallowed", remediation: "Replace createHash('sha1') with createHash('sha256') or 'sha384'.",
		pattern: regexp.MustCompile(`createHash\(\s*['"]sha-?1['"]\s*\)`),
	},
	{
		ruleID: "js.cipher.3des", symbol: "createCipheriv(des-ede3)", category: "cipher", assetType: "algorithm", algorithm: "3DES", primitive: "block-cipher", keyBits: 168,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "NIST SP 800-131A: 3DES is disallowed", remediation: "Replace des-ede3 with createCipheriv('aes-256-gcm', ...).",
		pattern: regexp.MustCompile(`createCipher(?:iv)?\(\s*['"](?:des-ede3[^'"]*|des3)['"]`),
	},
	{
		ruleID: "js.cipher.des", symbol: "createCipheriv(des)", category: "cipher", assetType: "algorithm", algorithm: "DES", primitive: "block-cipher", keyBits: 56,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "NIST SP 800-131A: DES is disallowed", remediation: "Replace des with createCipheriv('aes-256-gcm', ...).",
		pattern: regexp.MustCompile(`createCipher(?:iv)?\(\s*['"]des(?:-(?:cbc|ecb|cfb|ofb))?['"]`),
	},
	{
		ruleID: "js.cipher.rc4", symbol: "createCipheriv(rc4)", category: "cipher", assetType: "algorithm", algorithm: "RC4", primitive: "stream-cipher", keyBits: 128,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "RFC 7465: RC4 is prohibited", remediation: "Replace rc4 with createCipheriv('aes-256-gcm', ...).",
		pattern: regexp.MustCompile(`createCipher(?:iv)?\(\s*['"]rc4[^'"]*['"]`),
	},
	{
		ruleID: "js.rsa.keygen", symbol: "generateKeyPair(rsa)", category: "asymmetric", assetType: "algorithm", algorithm: "RSA", primitive: "pke",
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST FIPS 203/204: RSA is quantum-vulnerable", remediation: "Inventory RSA usage and plan migration to ML-KEM / ML-DSA.",
		pattern:   regexp.MustCompile(`generateKeyPair(?:Sync)?\(\s*['"]rsa['"](?:[^)]*?modulusLength\s*:\s*(\d+))?`),
		bitsGroup: 1,
	},
	{
		ruleID: "js.ec.keygen", symbol: "generateKeyPair(ec)", category: "asymmetric", assetType: "algorithm", algorithm: "ECDSA", primitive: "signature",
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST FIPS 204: Classical EC keys are quantum-vulnerable", remediation: "Plan migration to ML-DSA (FIPS 204).",
		pattern: regexp.MustCompile(`generateKeyPair(?:Sync)?\(\s*['"]ec['"]`),
	},
	{
		ruleID: "js.rsa.pkcs1v15", symbol: "RSA_PKCS1_PADDING", category: "padding", assetType: "algorithm", algorithm: "PKCS1v15", primitive: "pke",
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST SP 800-56B: RSA_PKCS1_PADDING is legacy", remediation: "Migrate to RSA_PKCS1_OAEP_PADDING and plan FIPS 203 migration.",
		pattern: regexp.MustCompile(`\bRSA_PKCS1_PADDING\b`),
	},
	{
		ruleID: "js.tls.version_1_0", symbol: "TLSv1", category: "tls", assetType: "protocol", algorithm: "TLS-1.0", primitive: "protocol",
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "RFC 8996: TLS 1.0 is disallowed", remediation: "Set minVersion: 'TLSv1.3'.",
		pattern: regexp.MustCompile(`(?:\bTLSv1_method\b|minVersion\s*:\s*['"]TLSv1(?:\.0)?['"])`),
	},
	{
		ruleID: "js.tls.version_1_1", symbol: "TLSv1.1", category: "tls", assetType: "protocol", algorithm: "TLS-1.1", primitive: "protocol",
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "RFC 8996: TLS 1.1 is disallowed", remediation: "Set minVersion: 'TLSv1.3'.",
		pattern: regexp.MustCompile(`(?:\bTLSv1_1_method\b|minVersion\s*:\s*['"]TLSv1\.1['"])`),
	},
	{
		ruleID: "js.tls.version_1_2", symbol: "TLSv1.2", category: "tls", assetType: "protocol", algorithm: "TLS-1.2", primitive: "protocol",
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST SP 800-52r2 / FIPS 203: TLS 1.2 lacks hybrid ML-KEM support", remediation: "Set minVersion: 'TLSv1.3' with X25519MLKEM768.",
		pattern: regexp.MustCompile(`(?:\bTLSv1_2_method\b|minVersion\s*:\s*['"]TLSv1\.2['"])`),
	},
	{
		ruleID: "js.tls.insecure_verify", symbol: "rejectUnauthorized:false", category: "tls", assetType: "protocol", algorithm: "INSECURE_TLS_VERIFY", primitive: "protocol",
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "NIST SP 800-52r2: Disabling TLS verification exposes traffic to MITM", remediation: "Remove rejectUnauthorized: false.",
		pattern: regexp.MustCompile(`rejectUnauthorized\s*:\s*false`),
	},
	{
		ruleID: "js.cipher.aes256gcm", symbol: "createCipheriv(aes-256-gcm)", category: "cipher", assetType: "algorithm", algorithm: "AES-256-GCM", primitive: "ae", keyBits: 256,
		hndlClass: HNDLQuantumResistantVerify, nistGuidance: "NIST SP 800-38D: aes-256-gcm meets post-quantum symmetric baseline", remediation: "No action required.",
		pattern: regexp.MustCompile(`createCipheriv\(\s*['"]aes-256-gcm['"]`),
	},
	{
		ruleID: "js.hash.sha256", symbol: "createHash(sha256)", category: "hash", assetType: "algorithm", algorithm: "SHA-256", primitive: "hash", keyBits: 256,
		hndlClass: HNDLQuantumResistantVerify, nistGuidance: "NIST FIPS 180-4: SHA-256 meets commercial post-quantum hash baseline", remediation: "No immediate action for commercial workloads; use SHA-384/SHA-512 for CNSA 2.0.",
		pattern: regexp.MustCompile(`createHash\(\s*['"]sha256['"]\s*\)`),
	},
}

var csharpRules = []lineRule{
	{
		ruleID: "csharp.hash.md5", symbol: "MD5.Create", category: "hash", assetType: "algorithm", algorithm: "MD5", primitive: "hash", keyBits: 128,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "NIST SP 800-131A: MD5 is cryptographically broken", remediation: "Replace MD5 with SHA256.Create() or SHA384.Create().",
		pattern: regexp.MustCompile(`\b(?:MD5\.Create|MD5CryptoServiceProvider)\b`),
	},
	{
		ruleID: "csharp.hash.sha1", symbol: "SHA1.Create", category: "hash", assetType: "algorithm", algorithm: "SHA-1", primitive: "hash", keyBits: 160,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "NIST SP 800-131A: SHA-1 is disallowed", remediation: "Replace SHA1 with SHA256.Create() or SHA384.Create().",
		pattern: regexp.MustCompile(`\b(?:SHA1\.Create|SHA1CryptoServiceProvider)\b`),
	},
	{
		ruleID: "csharp.cipher.3des", symbol: "TripleDES", category: "cipher", assetType: "algorithm", algorithm: "3DES", primitive: "block-cipher", keyBits: 168,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "NIST SP 800-131A: TripleDES is disallowed", remediation: "Replace TripleDES with AesGcm (256-bit key).",
		pattern: regexp.MustCompile(`\bTripleDES(?:CryptoServiceProvider|\.Create)?\b`),
	},
	{
		ruleID: "csharp.cipher.des", symbol: "DES.Create", category: "cipher", assetType: "algorithm", algorithm: "DES", primitive: "block-cipher", keyBits: 56,
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "NIST SP 800-131A: DES is disallowed", remediation: "Replace DES with AesGcm (256-bit key).",
		pattern: regexp.MustCompile(`\b(?:DES\.Create|DESCryptoServiceProvider)\b`),
	},
	{
		ruleID: "csharp.rsa.create", symbol: "RSA.Create", category: "asymmetric", assetType: "algorithm", algorithm: "RSA", primitive: "pke",
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST FIPS 203/204: RSA is quantum-vulnerable", remediation: "Ensure RSA >= 3072 during transition and plan ML-KEM / ML-DSA migration.",
		pattern:   regexp.MustCompile(`\b(?:RSA\.Create|RSACryptoServiceProvider)\(\s*(\d+)?\s*\)`),
		bitsGroup: 1,
	},
	{
		ruleID: "csharp.ecdsa.p256", symbol: "ECCurve.NamedCurves.nistP256", category: "asymmetric", assetType: "algorithm", algorithm: "ECDSA-P256", primitive: "signature", keyBits: 256,
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST FIPS 204: Classical ECDSA P-256 is quantum-vulnerable", remediation: "Inventory ECC usage and plan migration to ML-DSA (FIPS 204).",
		pattern: regexp.MustCompile(`\b(?:ECCurve\.NamedCurves\.nistP256)\b`),
	},
	{
		ruleID: "csharp.ecdsa.p384", symbol: "ECCurve.NamedCurves.nistP384", category: "asymmetric", assetType: "algorithm", algorithm: "ECDSA-P384", primitive: "signature", keyBits: 384,
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST FIPS 204: Classical ECDSA P-384 is quantum-vulnerable", remediation: "Inventory ECC usage and plan migration to ML-DSA (FIPS 204).",
		pattern: regexp.MustCompile(`\b(?:ECCurve\.NamedCurves\.nistP384)\b`),
	},
	{
		ruleID: "csharp.rsa.pkcs1v15", symbol: "RSAEncryptionPadding.Pkcs1", category: "padding", assetType: "algorithm", algorithm: "PKCS1v15", primitive: "pke",
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST SP 800-56B: PKCS#1 v1.5 padding is legacy", remediation: "Use RSAEncryptionPadding.OaepSHA256 and plan FIPS 203 migration.",
		pattern: regexp.MustCompile(`\bRSAEncryptionPadding\.Pkcs1\b`),
	},
	{
		ruleID: "csharp.tls.version_1_0", symbol: "SslProtocols.Tls", category: "tls", assetType: "protocol", algorithm: "TLS-1.0", primitive: "protocol",
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "RFC 8996: SslProtocols.Tls (TLS 1.0) is disallowed", remediation: "Use SslProtocols.Tls13.",
		pattern: regexp.MustCompile(`\bSslProtocols\.Tls\b`),
	},
	{
		ruleID: "csharp.tls.version_1_1", symbol: "SslProtocols.Tls11", category: "tls", assetType: "protocol", algorithm: "TLS-1.1", primitive: "protocol",
		hndlClass: HNDLImmediateLegacyBreak, nistGuidance: "RFC 8996: SslProtocols.Tls11 is disallowed", remediation: "Use SslProtocols.Tls13.",
		pattern: regexp.MustCompile(`\bSslProtocols\.Tls11\b`),
	},
	{
		ruleID: "csharp.tls.version_1_2", symbol: "SslProtocols.Tls12", category: "tls", assetType: "protocol", algorithm: "TLS-1.2", primitive: "protocol",
		hndlClass: HNDLAsymmetricMigration, nistGuidance: "NIST SP 800-52r2 / FIPS 203: TLS 1.2 lacks hybrid ML-KEM support", remediation: "Upgrade to SslProtocols.Tls13.",
		pattern: regexp.MustCompile(`\bSslProtocols\.Tls12\b`),
	},
	{
		ruleID: "csharp.tls.version_1_3", symbol: "SslProtocols.Tls13", category: "tls", assetType: "protocol", algorithm: "TLS-1.3", primitive: "protocol",
		hndlClass: HNDLQuantumResistantVerify, nistGuidance: "RFC 8446: TLS 1.3 supports hybrid post-quantum key exchange", remediation: "No action required.",
		pattern: regexp.MustCompile(`\bSslProtocols\.Tls13\b`),
	},
	{
		ruleID: "csharp.cipher.aesgcm", symbol: "AesGcm", category: "cipher", assetType: "algorithm", algorithm: "AES-GCM", primitive: "ae", keyBits: 0,
		hndlClass: HNDLQuantumResistantVerify, nistGuidance: "NIST SP 800-38D: AesGcm requires 256-bit keys for post-quantum symmetric baseline", remediation: "Verify 256-bit key provisioning.",
		pattern: regexp.MustCompile(`\bAesGcm\b`),
	},
	{
		ruleID: "csharp.hash.sha256", symbol: "SHA256.Create", category: "hash", assetType: "algorithm", algorithm: "SHA-256", primitive: "hash", keyBits: 256,
		hndlClass: HNDLQuantumResistantVerify, nistGuidance: "NIST FIPS 180-4: SHA-256 meets commercial post-quantum hash baseline", remediation: "No immediate action for commercial workloads; use SHA-384/SHA-512 for CNSA 2.0.",
		pattern: regexp.MustCompile(`\bSHA256\.Create\b`),
	},
}
