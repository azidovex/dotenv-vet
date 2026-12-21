// Package secrets detects leaked credentials, API tokens, private keys,
// database passwords, and high-entropy secrets in .env files, source files,
// directories, and staged git diffs.
//
// SECURITY INVARIANT: Raw secret values must never appear in any Finding field
// (Message, Hint, RedactedSnippet) or returned error. All secret excerpts are
// masked with model.RedactValue.
package secrets

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/azidovex/dotenv-vet/internal/model"
)

const (
	// DefaultMaxFileSize is the default maximum file size (5 MB) scanned by ScanFile/ScanDir.
	DefaultMaxFileSize int64 = 5 * 1024 * 1024

	// BinarySniffBytes is the number of leading bytes inspected for NUL bytes.
	BinarySniffBytes = 8 * 1024

	maxDefaultWorkers = 8
	jobQueueSize      = 256
)

var defaultIgnoredDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"dist":         true,
	"build":        true,
	"target":       true,
	".venv":        true,
	"__pycache__":  true,
	".next":        true,
	".cache":       true,
}

// Options configures secret scanning behavior. The zero value enables all
// curated patterns and Shannon entropy detection with safe DoS limits.
type Options struct {
	MaxFileSize        int64
	Workers            int
	IgnoreDirs         []string
	DisableHighEntropy bool
	// CustomPatterns are extra user-defined secret patterns (custom_patterns).
	CustomPatterns []CustomPattern
	// AllowlistKeys suppresses findings for these keys (exact or path.Match glob).
	AllowlistKeys []string
	// AllowlistPaths skips files whose path matches (exact, glob, or "dir/**").
	AllowlistPaths []string
}

// ScanEnvFile scans all entries in a parsed model.EnvFile for secrets.
func ScanEnvFile(env *model.EnvFile) []model.Finding {
	return ScanEnvFileWithOptions(env, Options{})
}

// ScanEnvFileWithOptions is ScanEnvFile with custom patterns and allowlists.
func ScanEnvFileWithOptions(env *model.EnvFile, opts Options) []model.Finding {
	if env == nil || len(env.Entries) == 0 {
		return nil
	}
	if pathAllowlisted(env.Path, opts.AllowlistPaths) {
		return nil
	}
	var findings []model.Finding
	for _, entry := range env.Entries {
		if isSuppressedLine(entry.Comment) {
			continue
		}
		if entry.Value == "" {
			continue
		}
		fs := scanLine(env.Path, entry.Line, entry.Value, entry.Key, entry.Value, true)
		fs = append(fs, customFindings(env.Path, entry.Line, entry.Key+"="+entry.Value, entry.Key, opts.CustomPatterns)...)
		findings = append(findings, filterAllowed(fs, opts.AllowlistKeys)...)
	}
	sortFindings(findings)
	return findings
}

// ScanContent scans raw file bytes line by line for secret patterns and
// high-entropy values.
func ScanContent(filename string, content []byte, opts Options) []model.Finding {
	if len(content) == 0 {
		return nil
	}
	if pathAllowlisted(filename, opts.AllowlistPaths) {
		return nil
	}
	// Skip binary payloads defensively.
	sniffLen := len(content)
	if sniffLen > BinarySniffBytes {
		sniffLen = BinarySniffBytes
	}
	if bytes.IndexByte(content[:sniffLen], 0) >= 0 {
		return nil
	}

	var findings []model.Finding
	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	lineNum := 0
	for sc.Scan() {
		lineNum++
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		key, val := extractKVFromLine(line)
		fs := scanLine(filename, lineNum, line, key, val, !opts.DisableHighEntropy)
		if !isSuppressedLine(line) {
			fs = append(fs, customFindings(filename, lineNum, line, key, opts.CustomPatterns)...)
		}
		findings = append(findings, filterAllowed(fs, opts.AllowlistKeys)...)
	}

	sortFindings(findings)
	return findings
}

// ScanFile reads and scans a single file for secrets. Symlinks, binary files,
// and files exceeding MaxFileSize are safely skipped with no error.
func ScanFile(path string, opts Options) ([]model.Finding, error) {
	return scanFileWithDisplayPath(path, path, opts)
}

func scanFileWithDisplayPath(absPath, displayPath string, opts Options) ([]model.Finding, error) {
	maxSize := opts.MaxFileSize
	if maxSize <= 0 {
		maxSize = DefaultMaxFileSize
	}

	info, err := os.Lstat(absPath)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", displayPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
		return nil, nil
	}
	if info.Size() > maxSize {
		return nil, nil
	}

	f, err := os.Open(absPath)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", displayPath, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", displayPath, err)
	}
	if int64(len(data)) > maxSize {
		return nil, nil
	}

	return ScanContent(displayPath, data, opts), nil
}

// ScanDir concurrently walks root and scans all non-binary, non-symlink files
// up to MaxFileSize for leaked secrets.
func ScanDir(ctx context.Context, root string, opts Options) ([]model.Finding, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve scan root: %w", err)
	}
	info, err := os.Stat(absRoot)
	if err != nil {
		return nil, fmt.Errorf("stat scan root: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("scan root %q is not a directory", root)
	}

	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
		if workers > maxDefaultWorkers {
			workers = maxDefaultWorkers
		}
		if workers < 1 {
			workers = 1
		}
	}

	ignoredDirs := make(map[string]bool, len(defaultIgnoredDirs)+len(opts.IgnoreDirs))
	for k, v := range defaultIgnoredDirs {
		ignoredDirs[k] = v
	}
	for _, d := range opts.IgnoreDirs {
		if d != "" {
			ignoredDirs[d] = true
		}
	}

	type job struct {
		absPath string
		relPath string
	}

	jobs := make(chan job, jobQueueSize)
	results := make(chan []model.Finding, jobQueueSize)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
				}
				fs, _ := scanFileWithDisplayPath(j.absPath, j.relPath, opts)
				if len(fs) > 0 {
					select {
					case results <- fs:
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}

	var allFindings []model.Finding
	var collectWG sync.WaitGroup
	collectWG.Add(1)
	go func() {
		defer collectWG.Done()
		for fs := range results {
			allFindings = append(allFindings, fs...)
		}
	}()

	walkErr := filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if path == absRoot {
			return nil
		}
		// Never follow symlinks.
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if ignoredDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, relErr := filepath.Rel(absRoot, path)
		if relErr != nil {
			rel = path
		}
		select {
		case jobs <- job{absPath: path, relPath: filepath.ToSlash(rel)}:
		case <-ctx.Done():
			return ctx.Err()
		}
		return nil
	})

	close(jobs)
	wg.Wait()
	close(results)
	collectWG.Wait()

	sortFindings(allFindings)

	if walkErr != nil && (errors.Is(walkErr, context.Canceled) || errors.Is(walkErr, context.DeadlineExceeded)) {
		return allFindings, walkErr
	}
	return allFindings, nil
}

var diffHunkRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@`)

// ScanStaged inspects staged git changes (`git diff --cached`) in repoDir for
// newly added secrets. Returns a descriptive error if repoDir is not a git
// repository or git cannot be executed.
func ScanStaged(ctx context.Context, repoDir string) ([]model.Finding, error) {
	return ScanStagedWithOptions(ctx, repoDir, Options{})
}

// ScanStagedWithOptions is ScanStaged with custom patterns and allowlists.
func ScanStagedWithOptions(ctx context.Context, repoDir string, opts Options) ([]model.Finding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if repoDir == "" {
		repoDir = "."
	}

	// Verify repoDir is inside a git repository before running diff.
	checkCmd := exec.CommandContext(ctx, "git", "-C", repoDir, "rev-parse", "--is-inside-work-tree")
	out, err := checkCmd.Output()
	if err != nil || strings.TrimSpace(string(out)) != "true" {
		return nil, fmt.Errorf("not a git repository: %s", repoDir)
	}

	diffCmd := exec.CommandContext(ctx, "git", "-C", repoDir, "diff", "--cached", "--unified=0", "--no-color")
	diffOut, err := diffCmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git diff --cached failed: %w", err)
	}

	return scanUnifiedDiff(diffOut, opts), nil
}

func scanUnifiedDiff(diffBytes []byte, opts Options) []model.Finding {
	if len(diffBytes) == 0 {
		return nil
	}

	var findings []model.Finding
	sc := bufio.NewScanner(bytes.NewReader(diffBytes))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	currentFile := ""
	currentLine := 0

	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.HasPrefix(line, "+++ b/") {
			currentFile = strings.TrimPrefix(line, "+++ b/")
			currentLine = 0
			continue
		}
		if strings.HasPrefix(line, "+++ /dev/null") {
			currentFile = ""
			currentLine = 0
			continue
		}
		if m := diffHunkRe.FindStringSubmatch(line); len(m) > 1 {
			if n, err := strconv.Atoi(m[1]); err == nil {
				currentLine = n
			}
			continue
		}
		if currentFile == "" || currentLine == 0 {
			continue
		}
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			added := line[1:]
			key, val := extractKVFromLine(added)
			var fs []model.Finding
			if !pathAllowlisted(currentFile, opts.AllowlistPaths) {
				fs = scanLine(currentFile, currentLine, added, key, val, true)
				if !isSuppressedLine(added) {
					fs = append(fs, customFindings(currentFile, currentLine, added, key, opts.CustomPatterns)...)
				}
				fs = filterAllowed(fs, opts.AllowlistKeys)
			}
			findings = append(findings, fs...)
			currentLine++
			continue
		}
		if strings.HasPrefix(line, " ") {
			currentLine++
		}
	}

	sortFindings(findings)
	return findings
}

func sortFindings(findings []model.Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Severity.Rank() != findings[j].Severity.Rank() {
			return findings[i].Severity.Rank() > findings[j].Severity.Rank()
		}
		if findings[i].Location.File != findings[j].Location.File {
			return findings[i].Location.File < findings[j].Location.File
		}
		if findings[i].Location.Line != findings[j].Location.Line {
			return findings[i].Location.Line < findings[j].Location.Line
		}
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		return findings[i].Key < findings[j].Key
	})
}
