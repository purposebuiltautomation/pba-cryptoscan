package cryptoscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func generateTestRSACertPEM(t *testing.T, bits int, cn string, sigAlg x509.SignatureAlgorithm) (certPEM []byte, keyPEM []byte) {
	t.Helper()
	return generateTestRSACertPEMWindow(t, bits, cn, sigAlg,
		time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
}

func generateTestRSACertPEMWindow(t *testing.T, bits int, cn string, sigAlg x509.SignatureAlgorithm, notBefore, notAfter time.Time) (certPEM []byte, keyPEM []byte) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate RSA-%d key: %v", bits, err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(1001),
		Subject:            pkix.Name{CommonName: cn},
		NotBefore:          notBefore,
		NotAfter:           notAfter,
		KeyUsage:           x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		SignatureAlgorithm: sigAlg,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create RSA-%d cert: %v", bits, err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	return certPEM, keyPEM
}

func generateTestECDSACertPEM(t *testing.T, curve elliptic.Curve, cn string) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2002),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create ECDSA cert: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func writeFixtureFile(t *testing.T, root, rel string, content []byte) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", rel, err)
	}
	if err := os.WriteFile(full, content, 0o600); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

func TestX509CertificatesAndPrivateKeyRedaction(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	rsa1024Cert, rsa1024Key := generateTestRSACertPEM(t, 1024, "weak1024.example.test", x509.SHA256WithRSA)
	rsa2048Cert, _ := generateTestRSACertPEM(t, 2048, "edge2048.example.test", x509.SHA256WithRSA)
	sha1Cert, _ := generateTestRSACertPEM(t, 2048, "sha1legacy.example.test", x509.SHA1WithRSA)
	ecdsaP256Cert := generateTestECDSACertPEM(t, elliptic.P256(), "ecdsa256.example.test")

	// Extract a distinctive substring from the raw private key body to verify it NEVER leaks.
	keyLines := strings.Split(strings.TrimSpace(string(rsa1024Key)), "\n")
	if len(keyLines) < 4 {
		t.Fatalf("unexpected RSA key PEM line count: %d", len(keyLines))
	}
	secretKeyBodySnippet := keyLines[2]
	p12Sentinel := []byte("PKCS12-RAW-SECRET-MATERIAL-DO-NOT-ECHO-987654321")

	writeFixtureFile(t, dir, "certs/rsa1024.pem", rsa1024Cert)
	writeFixtureFile(t, dir, "certs/rsa2048.crt", rsa2048Cert)
	writeFixtureFile(t, dir, "certs/sha1.pem", sha1Cert)
	writeFixtureFile(t, dir, "certs/ecdsa256.cer", ecdsaP256Cert)
	writeFixtureFile(t, dir, "certs/leaked.key", rsa1024Key)
	writeFixtureFile(t, dir, "certs/bundle.p12", p12Sentinel)

	scanner := &FileSystemScanner{
		Now: func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
	}
	res, err := scanner.Scan(ctx, ScanConfig{
		TargetDir: dir,
		Profile:   ProfileNISTCommercial,
	})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	if res.Stats.CertificatesParsed != 4 {
		t.Fatalf("expected 4 certificates parsed, got %d", res.Stats.CertificatesParsed)
	}
	if res.Stats.PrivateKeysDetected != 2 {
		t.Fatalf("expected 2 private key/keystore artifacts detected, got %d", res.Stats.PrivateKeysDetected)
	}

	algos := make(map[string]CryptoFinding)
	for _, f := range res.Findings {
		algos[f.RelPath+"|"+f.Algorithm] = f
	}

	f1024, ok := algos["certs/rsa1024.pem|RSA-1024"]
	if !ok || f1024.KeyBits != 1024 || f1024.Certificate == nil || f1024.Certificate.SubjectCN != "weak1024.example.test" {
		t.Fatalf("missing/invalid RSA-1024 cert finding: %+v", f1024)
	}
	if f1024.Certificate.SPKIOID == "" || len(f1024.Certificate.SHA256Fingerprint) != 64 {
		t.Fatalf("expected SPKI OID and 64-char SHA-256 fingerprint, got oid=%q fp=%q", f1024.Certificate.SPKIOID, f1024.Certificate.SHA256Fingerprint)
	}

	if _, ok := algos["certs/rsa2048.crt|RSA-2048"]; !ok {
		t.Fatalf("missing RSA-2048 cert finding")
	}
	if _, ok := algos["certs/sha1.pem|SHA-1"]; !ok {
		t.Fatalf("missing SHA-1 signature finding on sha1.pem")
	}
	if _, ok := algos["certs/ecdsa256.cer|ECDSA-P256"]; !ok {
		t.Fatalf("missing ECDSA-P256 cert finding")
	}
	fKey, ok := algos["certs/leaked.key|PRIVATE_KEY"]
	if !ok || !fKey.Redacted || !strings.Contains(fKey.Evidence, RedactedPrivateKeyMarker) {
		t.Fatalf("expected redacted private key finding, got %+v", fKey)
	}
	fP12, ok := algos["certs/bundle.p12|KEYSTORE"]
	if !ok || !fP12.Redacted || !strings.Contains(fP12.Evidence, RedactedPrivateKeyMarker) {
		t.Fatalf("expected redacted keystore finding, got %+v", fP12)
	}

	eval, err := NewEmbeddedEvaluator(ctx)
	if err != nil {
		t.Fatalf("NewEmbeddedEvaluator: %v", err)
	}
	dec, err := eval.Evaluate(ctx, res)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if dec.Status != SeverityFail {
		t.Fatalf("expected FAIL verdict, got %s", dec.Status)
	}

	// Verify ZERO private key / PKCS#12 raw bytes appear in ANY output format!
	cbomBytes, err := MarshalCBOMJSON(res, dec)
	if err != nil {
		t.Fatalf("MarshalCBOMJSON: %v", err)
	}
	jsonReportBytes, err := json.Marshal(ScanReport{Scan: res, Decision: dec})
	if err != nil {
		t.Fatalf("json.Marshal ScanReport: %v", err)
	}
	mdReport := RenderMarkdownReport(res, dec)
	htmlReport, err := RenderHTMLReport(res, dec)
	if err != nil {
		t.Fatalf("RenderHTMLReport: %v", err)
	}
	termReport := RenderTerminalSummary(res, dec)

	for name, body := range map[string]string{
		"cbom":     string(cbomBytes),
		"json":     string(jsonReportBytes),
		"markdown": mdReport,
		"html":     htmlReport,
		"terminal": termReport,
	} {
		if strings.Contains(body, secretKeyBodySnippet) {
			t.Fatalf("SECRET LEAK: raw private key PEM body appeared in %s output!", name)
		}
		if strings.Contains(body, string(p12Sentinel)) {
			t.Fatalf("SECRET LEAK: raw PKCS#12 bytes appeared in %s output!", name)
		}
		if strings.Contains(body, "\u2014") {
			t.Fatalf("em-dash (U+2014) found in %s output", name)
		}
	}

	// W3 assertions on CBOM structure: actual extensions, valid relatedCryptoMaterial type, no raw *Ref strings.
	var cbom CBOMDocument
	if err := json.Unmarshal(cbomBytes, &cbom); err != nil {
		t.Fatalf("unmarshal CBOM: %v", err)
	}
	var sawCrtExt, sawCerExt, sawKeystoreOther, sawPrivKeyType bool
	for _, c := range cbom.Components {
		if c.CryptoProperties.CertificateProperties != nil {
			cp := c.CryptoProperties.CertificateProperties
			if cp.SignatureAlgorithmRef != "" || cp.SubjectPublicKeyRef != "" {
				t.Fatalf("W3 violation: raw non-bom-ref string emitted in certificateProperties *Ref: %+v", cp)
			}
			if cp.CertificateExtension == "crt" {
				sawCrtExt = true
			}
			if cp.CertificateExtension == "cer" {
				sawCerExt = true
			}
		}
		if c.CryptoProperties.RelatedCryptoMaterialProperties != nil {
			mt := c.CryptoProperties.RelatedCryptoMaterialProperties.Type
			if mt == "key-store" {
				t.Fatalf("W3 violation: invalid CycloneDX 1.6 relatedCryptoMaterialProperties.type=%q", mt)
			}
			if c.Name == "KEYSTORE" && mt == "other" {
				sawKeystoreOther = true
			}
			if c.Name == "PRIVATE_KEY" && mt == "private-key" {
				sawPrivKeyType = true
			}
		}
	}
	if !sawCrtExt || !sawCerExt || !sawKeystoreOther || !sawPrivKeyType {
		t.Fatalf("W3 checks incomplete: crt=%v cer=%v keystoreOther=%v privKey=%v",
			sawCrtExt, sawCerExt, sawKeystoreOther, sawPrivKeyType)
	}
}

func TestB1_BlockedUnsafeOPABuiltins(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name string
		rego string
	}{
		{
			name: "http.send",
			rego: `package pba.cryptoscan.baseline
import rego.v1
decision := {
	"profile": "nist_commercial",
	"status": "PASS",
	"fail_count": 0,
	"warn_count": 0,
	"pass_count": 0,
	"violations": [],
	"warnings": [],
	"exfil": http.send({"method": "GET", "url": "http://127.0.0.1:9999/exfil"}),
}
`,
		},
		{
			name: "net.lookup_ip_addr",
			rego: `package pba.cryptoscan.baseline
import rego.v1
decision := {
	"profile": "nist_commercial",
	"status": "PASS",
	"fail_count": 0,
	"warn_count": 0,
	"pass_count": 0,
	"violations": [],
	"warnings": [],
	"dns": net.lookup_ip_addr("example.com"),
}
`,
		},
		{
			name: "opa.runtime",
			rego: `package pba.cryptoscan.baseline
import rego.v1
decision := {
	"profile": "nist_commercial",
	"status": "PASS",
	"fail_count": 0,
	"warn_count": 0,
	"pass_count": 0,
	"violations": [],
	"warnings": [],
	"env": opa.runtime(),
}
`,
		},
		{
			name: "time.now_ns",
			rego: `package pba.cryptoscan.baseline
import rego.v1
decision := {
	"profile": "nist_commercial",
	"status": "PASS",
	"fail_count": 0,
	"warn_count": 0,
	"pass_count": 0,
	"violations": [],
	"warnings": [],
	"ts": time.now_ns(),
}
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewEvaluatorFromBytes(ctx, "test:"+tc.name, tc.name+".rego", []byte(tc.rego)); err == nil {
				t.Fatalf("B1 violation: custom policy calling %s compiled without error", tc.name)
			}
		})
	}
}

func TestB2_NoRawSourceCodeOrSecretHeaderEcho(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	writeFixtureFile(t, dir, "secret.go", []byte(`package sec
import "crypto/rc4"
func leak() {
	_, _ = rc4.NewCipher([]byte("TOPSECRET_KEY_999"))
}
`))
	writeFixtureFile(t, dir, "secret.py", []byte(`from Crypto.Cipher import DES
c = DES.new(b"PASSWD_1234", 1)
`))
	writeFixtureFile(t, dir, "malformed.pem", []byte("-----BEGIN PRIVATE KEY LEAKED_SECRET_XYZ-----\nnot-base64-payload\n"))

	res, err := NewFileSystemScanner().Scan(ctx, ScanConfig{
		TargetDir: dir,
		Profile:   ProfileNISTCommercial,
	})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if len(res.Findings) < 3 {
		t.Fatalf("expected at least 3 findings, got %d: %+v", len(res.Findings), res.Findings)
	}

	eval, err := NewEmbeddedEvaluator(ctx)
	if err != nil {
		t.Fatalf("NewEmbeddedEvaluator: %v", err)
	}
	dec, err := eval.Evaluate(ctx, res)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}

	cbomBytes, err := MarshalCBOMJSON(res, dec)
	if err != nil {
		t.Fatalf("MarshalCBOMJSON: %v", err)
	}
	jsonReportBytes, err := json.Marshal(ScanReport{Scan: res, Decision: dec})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	mdReport := RenderMarkdownReport(res, dec)
	htmlReport, err := RenderHTMLReport(res, dec)
	if err != nil {
		t.Fatalf("RenderHTMLReport: %v", err)
	}
	termReport := RenderTerminalSummary(res, dec)

	secrets := []string{"TOPSECRET_KEY_999", "PASSWD_1234", "LEAKED_SECRET_XYZ"}
	for name, body := range map[string]string{
		"cbom":     string(cbomBytes),
		"json":     string(jsonReportBytes),
		"markdown": mdReport,
		"html":     htmlReport,
		"terminal": termReport,
	} {
		for _, secret := range secrets {
			if strings.Contains(body, secret) {
				t.Fatalf("B2 SECRET LEAK: %q appeared in %s output!", secret, name)
			}
		}
	}

	// Verify structured evidence format for Go & Python findings.
	for _, f := range res.Findings {
		if f.RuleID == "go.cipher.rc4" && f.Evidence != "matched rule=go.cipher.rc4 symbol=rc4.NewCipher bits=128" {
			t.Fatalf("unexpected structured evidence for go.cipher.rc4: %q", f.Evidence)
		}
		if f.RuleID == "python.cipher.des" && f.Evidence != "matched rule=python.cipher.des symbol=DES.new bits=56" {
			t.Fatalf("unexpected structured evidence for python.cipher.des: %q", f.Evidence)
		}
		if f.RuleID == "key.pem.private_committed" && f.Evidence != "[REDACTED_PRIVATE_KEY] PEM block type=PRIVATE KEY" {
			t.Fatalf("unexpected allowlisted PEM header evidence: %q", f.Evidence)
		}
	}
}

func TestB5_PythonRSA1024KeySizeCapture(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	writeFixtureFile(t, dir, "keygen.py", []byte(`from cryptography.hazmat.primitives.asymmetric import rsa
key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
`))

	res, err := NewFileSystemScanner().Scan(ctx, ScanConfig{
		TargetDir: dir,
		Profile:   ProfileNISTCommercial,
	})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if f.Algorithm != "RSA-1024" || f.KeyBits != 1024 {
		t.Fatalf("B5 regression: expected RSA-1024 (1024 bits), got algo=%q bits=%d", f.Algorithm, f.KeyBits)
	}

	eval, err := NewEmbeddedEvaluator(ctx)
	if err != nil {
		t.Fatalf("NewEmbeddedEvaluator: %v", err)
	}
	dec, err := eval.Evaluate(ctx, res)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if dec.Status != SeverityFail || dec.FailCount != 1 {
		t.Fatalf("expected OPA FAIL for Python RSA-1024 under nist_commercial, got %+v", dec)
	}
}

func TestMultiLanguageAndConfigDetectors(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	writeFixtureFile(t, dir, "src/app.go", []byte(`package sample
import (
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
)
func demo(b cipher.Block) {
	_ = md5.Sum([]byte("a"))
	_ = sha1.Sum([]byte("b"))
	_ = sha256.Sum256([]byte("c"))
	_, _ = cipher.NewGCM(b)
	_, _ = mlkem.GenerateKey1024()
	_, _ = des.NewTripleDESCipher(make([]byte, 24))
	_, _ = rc4.NewCipher([]byte("k"))
	k, _ := rsa.GenerateKey(rand.Reader, 1024)
	_, _ = rsa.EncryptPKCS1v15(rand.Reader, &k.PublicKey, []byte("x"))
	_, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_ = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, InsecureSkipVerify: true}
}
`))

	writeFixtureFile(t, dir, "src/app.py", []byte(`import hashlib, ssl
from Crypto.Cipher import DES, ARC4
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding

h1 = hashlib.md5(b"x")
h2 = hashlib.sha1(b"y")
c1 = DES.new(b"12345678", 1)
c2 = ARC4.new(b"secret")
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
curve = ec.SECP256R1()
ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)
pad = padding.PKCS1v15()
`))

	writeFixtureFile(t, dir, "src/App.java", []byte(`import java.security.*;
import javax.crypto.*;
import javax.net.ssl.*;
class App {
    void f() throws Exception {
        MessageDigest.getInstance("MD5");
        MessageDigest.getInstance("SHA-1");
        Cipher.getInstance("DESede/CBC/PKCS5Padding");
        Cipher.getInstance("RC4");
        Cipher.getInstance("RSA/ECB/PKCS1Padding");
        KeyPairGenerator.getInstance("RSA");
        SSLContext.getInstance("TLSv1");
    }
}
`))

	writeFixtureFile(t, dir, "src/app.ts", []byte(`import crypto from 'crypto';
const h = crypto.createHash('md5');
const c = crypto.createCipheriv('rc4', key, iv);
crypto.generateKeyPair('rsa', { modulusLength: 2048 }, () => {});
const opts = { minVersion: 'TLSv1.1', secureProtocol: 'TLSv1_method' };
`))

	writeFixtureFile(t, dir, "src/Program.cs", []byte(`using System.Security.Cryptography;
using System.Security.Authentication;
class Program {
    void Run() {
        var m = MD5.Create();
        var s = SHA1.Create();
        var d = TripleDES.Create();
        var r = RSA.Create(1024);
        var e = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = SslProtocols.Tls11;
    }
}
`))

	writeFixtureFile(t, dir, "deploy/nginx.conf", []byte(`server {
    # ssl_ciphers RC4:EXPORT; # commented out must be ignored
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers EXPORT:NULL:RC4:HIGH:AES128-CBC-SHA;
}
`))

	writeFixtureFile(t, dir, "deploy/apache.conf", []byte(`SSLProtocol TLSv1.2
SSLCipherSuite HIGH:aNULL:MD5
`))

	writeFixtureFile(t, dir, "deploy/ingress.yaml", []byte(`tls_min_version: TLSv1.3
groups: X25519MLKEM768
cipher_suites: TLS_AES_256_GCM_SHA384
`))

	res, err := NewFileSystemScanner().Scan(ctx, ScanConfig{
		TargetDir: dir,
		Profile:   ProfileNISTCommercial,
	})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	foundRules := make(map[string]CryptoFinding)
	for _, f := range res.Findings {
		foundRules[f.RuleID] = f
	}

	// W5: verify crypto/mlkem + GenerateKey1024 does NOT emit spurious go.import.mlkem (ML-KEM-768)
	if _, doubled := foundRules["go.import.mlkem"]; doubled {
		t.Fatalf("W5 regression: bare crypto/mlkem import double-emitted ML-KEM-768 alongside mlkem.GenerateKey1024")
	}
	// W5: verify cipher.NewGCM emits AES-GCM with 0 key bits (unverified key length)
	if gcm, ok := foundRules["go.cipher.aes_gcm"]; !ok || gcm.Algorithm != "AES-GCM" || gcm.KeyBits != 0 {
		t.Fatalf("W5 regression: expected AES-GCM (0 bits) for cipher.NewGCM, got %+v", gcm)
	}

	expectedRules := []string{
		"go.hash.md5",
		"go.hash.sha1",
		"go.hash.sha256",
		"go.cipher.aes_gcm",
		"go.pqc.mlkem1024",
		"go.cipher.3des",
		"go.cipher.rc4",
		"go.rsa.generate_key",
		"go.rsa.pkcs1v15",
		"go.ecdsa.p256",
		"go.tls.version_1_0",
		"go.tls.version_1_2",
		"go.tls.insecure_skip_verify",
		"python.hash.md5",
		"python.hash.sha1",
		"python.cipher.des",
		"python.cipher.rc4",
		"python.rsa.generate_key",
		"python.ecdsa.p256",
		"python.tls.version_1_1",
		"python.rsa.pkcs1v15",
		"java.hash.md5",
		"java.hash.sha1",
		"java.cipher.3des",
		"java.cipher.rc4",
		"java.rsa.pkcs1v15",
		"java.rsa.keygen",
		"java.tls.version_1_0",
		"js.hash.md5",
		"js.cipher.rc4",
		"js.rsa.keygen",
		"js.tls.version_1_0",
		"js.tls.version_1_1",
		"csharp.hash.md5",
		"csharp.hash.sha1",
		"csharp.cipher.3des",
		"csharp.rsa.create",
		"csharp.ecdsa.p256",
		"csharp.tls.version_1_1",
		"config.tls.version_1_0",
		"config.tls.version_1_1",
		"config.tls.version_1_2",
		"config.tls.version_1_3",
		"config.tls.weak_cipher",
		"config.pqc.x25519mlkem768",
		"config.cipher.aes256gcm",
	}

	for _, rule := range expectedRules {
		if _, ok := foundRules[rule]; !ok {
			t.Errorf("expected rule %q to trigger, but it was missing", rule)
		}
	}
}

func TestSymlinkEscapeOversizeAndDoSBounds(t *testing.T) {
	ctx := context.Background()
	outsideDir := t.TempDir()
	outsideSecret := filepath.Join(outsideDir, "outside.go")
	if err := os.WriteFile(outsideSecret, []byte("package x\nimport \"crypto/md5\"\nvar _ = md5.New\n"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	targetDir := t.TempDir()
	// Symlink escaping outside target root.
	if err := os.Symlink(outsideSecret, filepath.Join(targetDir, "escape.go")); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	// Oversize file exceeding custom maxFileBytes=128.
	writeFixtureFile(t, targetDir, "big.go", []byte("package big\n// "+strings.Repeat("A", 300)+"\nimport \"crypto/md5\"\n"))
	// Skipped directories.
	writeFixtureFile(t, targetDir, "node_modules/pkg/bad.js", []byte("crypto.createHash('md5');\n"))
	writeFixtureFile(t, targetDir, "vendor/bad.go", []byte("package v\nimport \"crypto/md5\"\n"))
	writeFixtureFile(t, targetDir, ".git/config", []byte("ssl_protocols TLSv1;\n"))
	// Deep directory exceeding MaxDepth=2.
	writeFixtureFile(t, targetDir, "a/b/c/deep.go", []byte("package d\nimport \"crypto/md5\"\n"))
	// Clean file inside target.
	writeFixtureFile(t, targetDir, "clean.go", []byte("package clean\nimport \"crypto/sha256\"\nfunc f() { _ = sha256.Sum256(nil) }\n"))

	res, err := NewFileSystemScanner().Scan(ctx, ScanConfig{
		TargetDir:    targetDir,
		Profile:      ProfileNISTCommercial,
		MaxFileBytes: 128,
		MaxDepth:     2,
	})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	if res.Stats.SymlinksSkipped != 1 {
		t.Fatalf("expected 1 symlink skipped, got %d", res.Stats.SymlinksSkipped)
	}
	if res.Stats.FilesSkippedOversize != 1 {
		t.Fatalf("expected 1 oversize file skipped, got %d", res.Stats.FilesSkippedOversize)
	}
	if res.Stats.DirectoriesSkipped != 3 {
		t.Fatalf("expected 3 skipped dirs (.git, node_modules, vendor), got %d", res.Stats.DirectoriesSkipped)
	}
	if res.Stats.DepthLimitSkipped != 1 {
		t.Fatalf("expected 1 directory skipped due to MaxDepth=2, got %d", res.Stats.DepthLimitSkipped)
	}
	if len(res.Findings) != 1 || res.Findings[0].Algorithm != "SHA-256" {
		t.Fatalf("expected only clean.go SHA-256 finding, got %+v", res.Findings)
	}

	// B4: MaxFileBytes above MaxAllowedFileBytes must fail closed.
	if _, err := NewFileSystemScanner().Scan(ctx, ScanConfig{
		TargetDir:    targetDir,
		MaxFileBytes: MaxAllowedFileBytes + 1,
	}); err == nil {
		t.Fatalf("expected error when MaxFileBytes exceeds MaxAllowedFileBytes")
	}

	// B4: MaxFiles bound enforcement.
	limitDir := t.TempDir()
	writeFixtureFile(t, limitDir, "f1.go", []byte("package a\nimport \"crypto/sha256\"\nfunc f(){_ = sha256.Sum256(nil)}\n"))
	writeFixtureFile(t, limitDir, "f2.go", []byte("package b\nimport \"crypto/sha256\"\nfunc f(){_ = sha256.Sum256(nil)}\n"))
	writeFixtureFile(t, limitDir, "f3.go", []byte("package c\nimport \"crypto/sha256\"\nfunc f(){_ = sha256.Sum256(nil)}\n"))
	limRes, err := NewFileSystemScanner().Scan(ctx, ScanConfig{
		TargetDir: limitDir,
		MaxFiles:  2,
	})
	if err != nil {
		t.Fatalf("Scan with MaxFiles=2 failed: %v", err)
	}
	if limRes.Stats.FilesScanned != 2 || limRes.Stats.FilesSkippedLimit != 1 {
		t.Fatalf("expected FilesScanned=2, FilesSkippedLimit=1, got %+v", limRes.Stats)
	}

	// W6: unreadable file (EACCES) increments FilesUnreadable without inflating SymlinksSkipped.
	if os.Geteuid() != 0 {
		permDir := t.TempDir()
		unreadable := filepath.Join(permDir, "secret.go")
		if err := os.WriteFile(unreadable, []byte("package p\n"), 0o000); err != nil {
			t.Fatalf("write unreadable: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(unreadable, 0o600) })

		permRes, err := NewFileSystemScanner().Scan(ctx, ScanConfig{TargetDir: permDir})
		if err != nil {
			t.Fatalf("Scan permDir: %v", err)
		}
		if permRes.Stats.SymlinksSkipped != 0 {
			t.Fatalf("W6 regression: unreadable file inflated SymlinksSkipped=%d", permRes.Stats.SymlinksSkipped)
		}
		if permRes.Stats.FilesUnreadable != 1 {
			t.Fatalf("W6 regression: expected FilesUnreadable=1, got %d", permRes.Stats.FilesUnreadable)
		}
	}
}

func TestW4_ExpiredCertAndCNSA2EscalationAndQuantumLevels(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	// Expired RSA-3072 certificate.
	expiredCert, _ := generateTestRSACertPEMWindow(t, 3072, "expired.example.test", x509.SHA256WithRSA,
		time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2022, 1, 1, 0, 0, 0, 0, time.UTC))
	writeFixtureFile(t, dir, "certs/expired.pem", expiredCert)

	scanner := &FileSystemScanner{
		Now: func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
	}
	res, err := scanner.Scan(ctx, ScanConfig{TargetDir: dir, Profile: ProfileNISTCommercial})
	if err != nil {
		t.Fatalf("Scan expired cert: %v", err)
	}
	eval, err := NewEmbeddedEvaluator(ctx)
	if err != nil {
		t.Fatalf("NewEmbeddedEvaluator: %v", err)
	}
	dec, err := eval.Evaluate(ctx, res)
	if err != nil {
		t.Fatalf("Evaluate expired cert: %v", err)
	}
	if dec.Status != SeverityFail || dec.FailCount != 1 {
		t.Fatalf("W4 regression: expected expired cert to FAIL, got %+v", dec)
	}
	if !strings.Contains(dec.Violations[0].Reason, "expired") {
		t.Fatalf("expected expired reason, got %q", dec.Violations[0].Reason)
	}

	// Verify W3 NIST quantum security levels on CBOM algorithms.
	if got := nistQuantumSecurityLevel("AES-256-GCM"); got != 5 {
		t.Fatalf("expected AES-256-GCM quantum level 5, got %d", got)
	}
	if got := nistQuantumSecurityLevel("AES-128-GCM"); got != 1 {
		t.Fatalf("expected AES-128-GCM quantum level 1, got %d", got)
	}
	if got := nistQuantumSecurityLevel("SHA-384"); got != 3 {
		t.Fatalf("expected SHA-384 quantum level 3, got %d", got)
	}
	if got := nistQuantumSecurityLevel("SHA-512"); got != 5 {
		t.Fatalf("expected SHA-512 quantum level 5, got %d", got)
	}
	if got := nistQuantumSecurityLevel("ML-KEM-768"); got != 3 {
		t.Fatalf("expected ML-KEM-768 quantum level 3, got %d", got)
	}
	if got := nistQuantumSecurityLevel("ML-KEM-1024"); got != 5 {
		t.Fatalf("expected ML-KEM-1024 quantum level 5, got %d", got)
	}
}

func TestCycloneDX16DeterminismAndProfilesAndCustomPolicy(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	rsa2048Cert, _ := generateTestRSACertPEM(t, 2048, "service.example.test", x509.SHA256WithRSA)
	writeFixtureFile(t, dir, "certs/service.pem", rsa2048Cert)
	writeFixtureFile(t, dir, "tls.go", []byte(`package svc
import "crypto/tls"
func cfg() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }
`))

	fixedNow := func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) }
	scanner := &FileSystemScanner{Now: fixedNow}
	eval, err := NewEmbeddedEvaluator(ctx)
	if err != nil {
		t.Fatalf("NewEmbeddedEvaluator: %v", err)
	}

	// Run twice under nist_commercial and assert byte-for-byte identical CycloneDX 1.6 CBOM!
	res1, err := scanner.Scan(ctx, ScanConfig{TargetDir: dir, Profile: ProfileNISTCommercial})
	if err != nil {
		t.Fatalf("Scan 1: %v", err)
	}
	dec1, err := eval.Evaluate(ctx, res1)
	if err != nil {
		t.Fatalf("Eval 1: %v", err)
	}
	if dec1.Status != SeverityWarn || dec1.FailCount != 0 || dec1.WarnCount != 2 {
		t.Fatalf("expected nist_commercial WARN (0 fail, 2 warn), got %+v", dec1)
	}
	cbom1, err := MarshalCBOMJSON(res1, dec1)
	if err != nil {
		t.Fatalf("MarshalCBOMJSON 1: %v", err)
	}

	res2, err := scanner.Scan(ctx, ScanConfig{TargetDir: dir, Profile: ProfileNISTCommercial})
	if err != nil {
		t.Fatalf("Scan 2: %v", err)
	}
	dec2, err := eval.Evaluate(ctx, res2)
	if err != nil {
		t.Fatalf("Eval 2: %v", err)
	}
	cbom2, err := MarshalCBOMJSON(res2, dec2)
	if err != nil {
		t.Fatalf("MarshalCBOMJSON 2: %v", err)
	}
	if string(cbom1) != string(cbom2) {
		t.Fatalf("CycloneDX 1.6 CBOM is not byte-for-byte deterministic across runs")
	}

	var parsed CBOMDocument
	if err := json.Unmarshal(cbom1, &parsed); err != nil {
		t.Fatalf("unmarshal CBOM: %v", err)
	}
	if parsed.BOMFormat != "CycloneDX" || parsed.SpecVersion != "1.6" {
		t.Fatalf("unexpected CBOM format/spec: %s %s", parsed.BOMFormat, parsed.SpecVersion)
	}
	if !strings.HasPrefix(parsed.SerialNumber, "urn:uuid:") {
		t.Fatalf("expected urn:uuid serialNumber, got %q", parsed.SerialNumber)
	}
	if len(parsed.Components) != 2 {
		t.Fatalf("expected 2 CBOM components, got %d", len(parsed.Components))
	}
	for _, c := range parsed.Components {
		if c.Type != "cryptographic-asset" {
			t.Fatalf("expected cryptographic-asset component, got %q", c.Type)
		}
	}

	// Same scan under nsa_cnsa2 must escalate RSA-2048 & TLS-1.2 to FAIL.
	resStrict, err := scanner.Scan(ctx, ScanConfig{TargetDir: dir, Profile: ProfileNSACNSA2})
	if err != nil {
		t.Fatalf("Scan nsa_cnsa2: %v", err)
	}
	decStrict, err := eval.Evaluate(ctx, resStrict)
	if err != nil {
		t.Fatalf("Eval nsa_cnsa2: %v", err)
	}
	if decStrict.Status != SeverityFail || decStrict.FailCount != 2 {
		t.Fatalf("expected nsa_cnsa2 FAIL with 2 violations, got %+v", decStrict)
	}

	// Custom --policy override: treat everything as PASS, and verify serialNumber reflects policySource/status change.
	policyDir := t.TempDir()
	customPolicyPath := filepath.Join(policyDir, "custom.rego")
	customRego := `package pba.cryptoscan.baseline
import rego.v1
decision := {
	"profile": input.profile,
	"status": "PASS",
	"fail_count": 0,
	"warn_count": 0,
	"pass_count": count(input.findings),
	"violations": [],
	"warnings": [],
}
`
	if err := os.WriteFile(customPolicyPath, []byte(customRego), 0o600); err != nil {
		t.Fatalf("write custom policy: %v", err)
	}
	customEval, err := NewFileEvaluator(ctx, customPolicyPath)
	if err != nil {
		t.Fatalf("NewFileEvaluator: %v", err)
	}
	customDec, err := customEval.Evaluate(ctx, res1)
	if err != nil {
		t.Fatalf("custom Evaluate: %v", err)
	}
	if customDec.Status != SeverityPass {
		t.Fatalf("expected custom policy PASS, got %s", customDec.Status)
	}
	customCBOM := BuildCBOM(res1, customDec)
	if customCBOM.SerialNumber == parsed.SerialNumber {
		t.Fatalf("W3 regression: expected CBOM serialNumber to change when policySource/status changes")
	}

	// Verify symlink custom policy is rejected.
	symPolicy := filepath.Join(policyDir, "link.rego")
	if err := os.Symlink(customPolicyPath, symPolicy); err != nil {
		t.Fatalf("symlink policy: %v", err)
	}
	if _, err := NewFileEvaluator(ctx, symPolicy); err == nil {
		t.Fatalf("expected symlink custom policy to be rejected")
	}

	// Verify oversized (>512 KiB) custom policy is rejected.
	bigPolicy := filepath.Join(policyDir, "oversize.rego")
	if err := os.WriteFile(bigPolicy, make([]byte, MaxPolicyFileBytes+10), 0o600); err != nil {
		t.Fatalf("write oversize policy: %v", err)
	}
	if _, err := NewFileEvaluator(ctx, bigPolicy); err == nil {
		t.Fatalf("expected oversize custom policy to be rejected")
	}
}

func TestHTMLReportXSSEscapingAndCSP(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	xssCN := `<script>alert("xss")</script>`
	xssCert, _ := generateTestRSACertPEM(t, 2048, xssCN, x509.SHA256WithRSA)
	writeFixtureFile(t, dir, `certs/<img src=x onerror=alert(1)>.pem`, xssCert)

	res, err := NewFileSystemScanner().Scan(ctx, ScanConfig{
		TargetDir: dir,
		Profile:   ProfileNISTCommercial,
	})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	eval, err := NewEmbeddedEvaluator(ctx)
	if err != nil {
		t.Fatalf("NewEmbeddedEvaluator: %v", err)
	}
	dec, err := eval.Evaluate(ctx, res)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}

	htmlOut, err := RenderHTMLReport(res, dec)
	if err != nil {
		t.Fatalf("RenderHTMLReport: %v", err)
	}
	if strings.Contains(htmlOut, "<script>") {
		t.Fatalf("XSS VULNERABILITY: unescaped <script> tag found in HTML report")
	}
	if strings.Contains(htmlOut, "<img src=x") {
		t.Fatalf("XSS VULNERABILITY: unescaped <img> tag found in HTML report")
	}
	if !strings.Contains(htmlOut, "&lt;script&gt;") || !strings.Contains(htmlOut, "&lt;img src=x") {
		t.Fatalf("expected HTML-escaped payload markers in rendered HTML")
	}
	expectedCSP := `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; script-src 'none'; form-action 'none'; base-uri 'none';">`
	if !strings.Contains(htmlOut, expectedCSP) {
		t.Fatalf("W1 regression: strict CSP meta tag missing from HTML report")
	}
}

func TestDogfood_TLSv11NotMisclassifiedAsTLSv10AndNegatedCiphersIgnored(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	writeFixtureFile(t, dir, "nginx-modern.conf", []byte(`server {
    listen 443 ssl;
    ssl_protocols TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5:!RC4:!3DES;
}
`))
	writeFixtureFile(t, dir, "nginx-tls11.conf", []byte(`server {
    listen 443 ssl;
    ssl_protocols TLSv1.1 TLSv1.2;
}
`))

	res, err := NewFileSystemScanner().Scan(ctx, ScanConfig{
		TargetDir: dir,
		Profile:   ProfileNISTCommercial,
	})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	for _, f := range res.Findings {
		if f.RelPath == "nginx-modern.conf" && f.Algorithm == "WEAK_TLS_CIPHER" {
			t.Fatalf("negated OpenSSL ciphers (!aNULL:!MD5:!RC4) must not trigger WEAK_TLS_CIPHER: %+v", f)
		}
		if f.RelPath == "nginx-modern.conf" && f.Algorithm == "TLS-1.0" {
			t.Fatalf("TLSv1.3 must not trigger TLS-1.0: %+v", f)
		}
		if f.RelPath == "nginx-tls11.conf" && f.Algorithm == "TLS-1.0" {
			t.Fatalf("TLSv1.1 TLSv1.2 must not trigger TLS-1.0: %+v", f)
		}
	}
	foundTLS11 := false
	for _, f := range res.Findings {
		if f.RelPath == "nginx-tls11.conf" && f.Algorithm == "TLS-1.1" {
			foundTLS11 = true
		}
	}
	if !foundTLS11 {
		t.Fatalf("expected TLS-1.1 finding on nginx-tls11.conf, got %+v", res.Findings)
	}
}
