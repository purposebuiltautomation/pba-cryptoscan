package cryptoscan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

var skippedDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"dist":         true,
	"build":        true,
	"__pycache__":  true,
	".venv":        true,
	"venv":         true,
	".idea":        true,
	".vscode":      true,
}

type scanLimits struct {
	maxFileBytes  int64
	maxFiles      int
	maxTotalBytes int64
	maxDepth      int
	totalBytes    int64
}

// FileSystemScanner performs offline, deterministic, symlink-safe cryptographic scanning
// strictly confined inside os.Root with bounded file count, total bytes, and recursion depth.
type FileSystemScanner struct {
	Now func() time.Time
}

// NewFileSystemScanner creates a new offline scanner with deterministic traversal.
func NewFileSystemScanner() *FileSystemScanner {
	return &FileSystemScanner{
		Now: func() time.Time { return time.Now().UTC() },
	}
}

// Scan walks TargetDir deterministically strictly through os.Root without following symlinks.
func (s *FileSystemScanner) Scan(ctx context.Context, cfg ScanConfig) (ScanResult, error) {
	if strings.TrimSpace(cfg.TargetDir) == "" {
		return ScanResult{}, errors.New("target directory is required")
	}
	profile, err := ParseRiskProfile(string(cfg.Profile))
	if err != nil {
		return ScanResult{}, err
	}

	maxFileBytes := cfg.MaxFileBytes
	if maxFileBytes == 0 {
		maxFileBytes = DefaultMaxFileBytes
	}
	if maxFileBytes < 0 || maxFileBytes > MaxAllowedFileBytes {
		return ScanResult{}, fmt.Errorf("max_file_bytes must be between 1 and %d", MaxAllowedFileBytes)
	}
	maxFiles := cfg.MaxFiles
	if maxFiles <= 0 {
		maxFiles = DefaultMaxFiles
	}
	maxTotalBytes := cfg.MaxTotalBytes
	if maxTotalBytes <= 0 {
		maxTotalBytes = DefaultMaxTotalBytes
	}
	maxDepth := cfg.MaxDepth
	if maxDepth <= 0 {
		maxDepth = DefaultMaxDepth
	}

	absRoot, err := filepath.Abs(filepath.Clean(cfg.TargetDir))
	if err != nil {
		return ScanResult{}, fmt.Errorf("resolve target dir: %w", err)
	}
	rootInfo, err := os.Lstat(absRoot)
	if err != nil {
		return ScanResult{}, fmt.Errorf("stat target dir: %w", err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 {
		return ScanResult{}, errors.New("target directory must not be a symlink")
	}
	if !rootInfo.IsDir() {
		return ScanResult{}, fmt.Errorf("target path %q is not a directory", absRoot)
	}

	rootFS, err := os.OpenRoot(absRoot)
	if err != nil {
		return ScanResult{}, fmt.Errorf("open confined root: %w", err)
	}
	defer func() { _ = rootFS.Close() }()

	nowFn := s.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn()

	limits := &scanLimits{
		maxFileBytes:  maxFileBytes,
		maxFiles:      maxFiles,
		maxTotalBytes: maxTotalBytes,
		maxDepth:      maxDepth,
	}

	var (
		findings []CryptoFinding
		stats    ScanStats
	)

	if err := s.walkDir(ctx, rootFS, "", 0, limits, now, &findings, &stats); err != nil {
		return ScanResult{}, err
	}

	sorted := SortFindings(findings)
	return ScanResult{
		ToolVersion: Version,
		TargetName:  filepath.Base(absRoot),
		Profile:     profile,
		Findings:    sorted,
		Stats:       stats,
	}, nil
}

func (s *FileSystemScanner) walkDir(
	ctx context.Context,
	rootFS *os.Root,
	relDir string,
	depth int,
	limits *scanLimits,
	now time.Time,
	findings *[]CryptoFinding,
	stats *ScanStats,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	dirTarget := "."
	if relDir != "" {
		dirTarget = filepath.FromSlash(relDir)
	}

	dirFile, err := rootFS.Open(dirTarget)
	if err != nil {
		if isSymlinkOrEscapeErr(err) {
			stats.SymlinksSkipped++
			return nil
		}
		if relDir == "" {
			return fmt.Errorf("open root directory: %w", err)
		}
		stats.FilesUnreadable++
		return nil
	}
	entries, readErr := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if readErr != nil {
		if relDir == "" {
			return fmt.Errorf("read root directory: %w", readErr)
		}
		stats.FilesUnreadable++
		return nil
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := entry.Name()
		relPath := name
		if relDir != "" {
			relPath = relDir + "/" + name
		}
		fsRel := filepath.FromSlash(relPath)

		// Strictly inspect every entry through rootFS.Lstat (zero un-confined os.Lstat).
		info, err := rootFS.Lstat(fsRel)
		if err != nil {
			if isSymlinkOrEscapeErr(err) {
				stats.SymlinksSkipped++
			} else {
				stats.FilesUnreadable++
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			stats.SymlinksSkipped++
			continue
		}

		if info.IsDir() {
			if skippedDirs[name] {
				stats.DirectoriesSkipped++
				continue
			}
			if depth+1 > limits.maxDepth {
				stats.DepthLimitSkipped++
				continue
			}
			if err := s.walkDir(ctx, rootFS, relPath, depth+1, limits, now, findings, stats); err != nil {
				return err
			}
			continue
		}

		if !info.Mode().IsRegular() {
			continue
		}

		if stats.FilesScanned >= limits.maxFiles {
			stats.FilesSkippedLimit++
			continue
		}

		if info.Size() > limits.maxFileBytes {
			stats.FilesSkippedOversize++
			continue
		}

		ext := strings.ToLower(filepath.Ext(name))
		if isKeystoreExtension(ext) {
			stats.FilesScanned++
			stats.PrivateKeysDetected++
			*findings = append(*findings, buildKeystoreFinding(relPath))
			continue
		}

		if limits.totalBytes+info.Size() > limits.maxTotalBytes {
			stats.FilesSkippedLimit++
			continue
		}

		raw, oversize, err := readConfinedFileBounded(rootFS, fsRel, limits.maxFileBytes)
		if err != nil {
			if isSymlinkOrEscapeErr(err) {
				stats.SymlinksSkipped++
			} else {
				stats.FilesUnreadable++
			}
			continue
		}
		if oversize {
			stats.FilesSkippedOversize++
			continue
		}
		if limits.totalBytes+int64(len(raw)) > limits.maxTotalBytes {
			stats.FilesSkippedLimit++
			continue
		}
		limits.totalBytes += int64(len(raw))
		stats.FilesScanned++

		// Check PEM / X.509 certificates and embedded private keys.
		binary := looksBinary(raw)
		if isPEMOrCertExtension(ext) || (!binary && bytes.Contains(raw, []byte("-----BEGIN "))) {
			pemFindings, certs, privs := scanPEMAndX509(relPath, raw, now)
			*findings = append(*findings, pemFindings...)
			stats.CertificatesParsed += certs
			stats.PrivateKeysDetected += privs
		}

		if binary {
			continue
		}

		lang := detectLanguage(relPath)
		switch lang {
		case "go":
			*findings = append(*findings, scanGoFile(relPath, raw)...)
		case "python":
			*findings = append(*findings, scanWithLineRules(relPath, "python", string(raw), pythonRules)...)
		case "java":
			*findings = append(*findings, scanWithLineRules(relPath, "java", string(raw), javaRules)...)
		case "javascript":
			*findings = append(*findings, scanWithLineRules(relPath, "javascript", string(raw), jsRules)...)
		case "csharp":
			*findings = append(*findings, scanWithLineRules(relPath, "csharp", string(raw), csharpRules)...)
		case "config":
			*findings = append(*findings, scanConfigFile(relPath, string(raw))...)
		}
	}
	return nil
}

var errSymlinkOrEscape = errors.New("symlink or path escape rejected")

func isSymlinkOrEscapeErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errSymlinkOrEscape) || errors.Is(err, syscall.ELOOP) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "escapes from parent") || strings.Contains(msg, "path escapes")
}

func readConfinedFileBounded(rootFS *os.Root, fsRel string, maxBytes int64) ([]byte, bool, error) {
	// Re-check via rootFS.Lstat right before open to catch TOCTOU symlink replacement.
	linfo, err := rootFS.Lstat(fsRel)
	if err != nil {
		return nil, false, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, false, errSymlinkOrEscape
	}
	if !linfo.Mode().IsRegular() {
		return nil, false, errors.New("not a regular file")
	}

	f, err := rootFS.Open(fsRel)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = f.Close() }()

	finfo, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !finfo.Mode().IsRegular() {
		return nil, false, errors.New("not a regular file")
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > maxBytes {
		return nil, true, nil
	}
	return data, false, nil
}

func looksBinary(data []byte) bool {
	sample := data
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	return bytes.IndexByte(sample, 0) >= 0
}
