// Package codescan provides a concurrent, .gitignore-aware multi-language
// source code scanner that extracts environment variable references and
// cross-checks them against declared .env and .env.schema keys.
package codescan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"

	"github.com/azidovex/dotenv-vet/internal/model"
)

const (
	// DefaultMaxFileSize is the default maximum file size (5 MB) scanned by ScanDir.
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

// Options configures ScanDir behavior. The zero value uses safe defaults:
// bounded worker pool, 5 MB file limit, .gitignore enabled, and standard
// ignored directories.
type Options struct {
	Workers          int
	MaxFileSize      int64
	IgnoreDirs       []string
	DisableGitignore bool
}

// Warning records a non-fatal issue encountered while scanning (such as an
// unreadable file, oversized file, or skipped symlink).
type Warning struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Result holds the deterministically sorted output of ScanDir.
type Result struct {
	Refs         []model.CodeRef `json:"refs"`
	FilesScanned int             `json:"files_scanned"`
	FilesSkipped int             `json:"files_skipped"`
	Warnings     []Warning       `json:"warnings,omitempty"`
}

type fileJob struct {
	absPath string
	relPath string
	lang    string
}

type fileOutcome struct {
	refs    []model.CodeRef
	warning *Warning
	scanned bool
	skipped bool
}

// ScanDir walks root concurrently using a bounded worker pool and extracts
// environment variable references from supported source and config files.
func ScanDir(ctx context.Context, root string, opts Options) (*Result, error) {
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

	maxSize := opts.MaxFileSize
	if maxSize <= 0 {
		maxSize = DefaultMaxFileSize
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

	var matcher *gitignoreMatcher
	if !opts.DisableGitignore {
		matcher = newGitignoreMatcher()
	}

	jobs := make(chan fileJob, jobQueueSize)
	outcomes := make(chan fileOutcome, jobQueueSize)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
				}
				out := processFile(job, maxSize)
				select {
				case outcomes <- out:
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	res := &Result{}
	var collectWG sync.WaitGroup
	collectWG.Add(1)
	go func() {
		defer collectWG.Done()
		for out := range outcomes {
			if out.scanned {
				res.FilesScanned++
			}
			if out.skipped {
				res.FilesSkipped++
			}
			if out.warning != nil {
				res.Warnings = append(res.Warnings, *out.warning)
			}
			if len(out.refs) > 0 {
				res.Refs = append(res.Refs, out.refs...)
			}
		}
	}()

	var walkWarnings []Warning
	walkSkipped := 0

	walkErr := filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		rel, relErr := filepath.Rel(absRoot, path)
		if relErr != nil {
			rel = path
		}
		relSlash := filepath.ToSlash(rel)

		if err != nil {
			walkSkipped++
			walkWarnings = append(walkWarnings, Warning{
				Path:   relSlash,
				Reason: fmt.Sprintf("unreadable path: %v", err),
			})
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if path == absRoot {
			if matcher != nil {
				_ = matcher.loadFile(filepath.Join(path, ".gitignore"), "")
			}
			return nil
		}

		// Security guard: never follow symlinks (prevents cycles & root escapes).
		if d.Type()&os.ModeSymlink != 0 {
			walkSkipped++
			walkWarnings = append(walkWarnings, Warning{
				Path:   relSlash,
				Reason: "skipped symlink",
			})
			return nil
		}

		if d.IsDir() {
			if ignoredDirs[d.Name()] {
				return filepath.SkipDir
			}
			if matcher != nil && matcher.Match(relSlash, true) {
				return filepath.SkipDir
			}
			if matcher != nil {
				_ = matcher.loadFile(filepath.Join(path, ".gitignore"), relSlash)
			}
			return nil
		}

		if matcher != nil && matcher.Match(relSlash, false) {
			walkSkipped++
			return nil
		}

		lang := DetectLanguage(path)
		if lang == "" {
			return nil
		}

		select {
		case jobs <- fileJob{absPath: path, relPath: relSlash, lang: lang}:
		case <-ctx.Done():
			return ctx.Err()
		}
		return nil
	})

	close(jobs)
	wg.Wait()
	close(outcomes)
	collectWG.Wait()

	res.FilesSkipped += walkSkipped
	res.Warnings = append(res.Warnings, walkWarnings...)

	sort.Slice(res.Refs, func(i, j int) bool {
		if res.Refs[i].File != res.Refs[j].File {
			return res.Refs[i].File < res.Refs[j].File
		}
		if res.Refs[i].Line != res.Refs[j].Line {
			return res.Refs[i].Line < res.Refs[j].Line
		}
		if res.Refs[i].Key != res.Refs[j].Key {
			return res.Refs[i].Key < res.Refs[j].Key
		}
		return res.Refs[i].Expr < res.Refs[j].Expr
	})

	sort.Slice(res.Warnings, func(i, j int) bool {
		if res.Warnings[i].Path != res.Warnings[j].Path {
			return res.Warnings[i].Path < res.Warnings[j].Path
		}
		return res.Warnings[i].Reason < res.Warnings[j].Reason
	})

	if walkErr != nil && errors.Is(walkErr, context.Canceled) {
		return res, walkErr
	}
	if walkErr != nil && errors.Is(walkErr, context.DeadlineExceeded) {
		return res, walkErr
	}
	return res, nil
}

func processFile(job fileJob, maxSize int64) fileOutcome {
	// Re-check via Lstat to guard against TOCTOU symlink swaps.
	info, err := os.Lstat(job.absPath)
	if err != nil {
		return fileOutcome{
			skipped: true,
			warning: &Warning{Path: job.relPath, Reason: fmt.Sprintf("stat failed: %v", err)},
		}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fileOutcome{
			skipped: true,
			warning: &Warning{Path: job.relPath, Reason: "skipped symlink"},
		}
	}
	if info.Size() > maxSize {
		return fileOutcome{
			skipped: true,
			warning: &Warning{
				Path:   job.relPath,
				Reason: fmt.Sprintf("skipped oversized file (%d bytes > %d limit)", info.Size(), maxSize),
			},
		}
	}

	f, err := os.Open(job.absPath)
	if err != nil {
		return fileOutcome{
			skipped: true,
			warning: &Warning{Path: job.relPath, Reason: fmt.Sprintf("unreadable file: %v", err)},
		}
	}
	defer f.Close()

	// Sniff first 8KB for NUL bytes to detect binary files.
	sniff := make([]byte, BinarySniffBytes)
	n, err := f.Read(sniff)
	if err != nil && !errors.Is(err, io.EOF) {
		return fileOutcome{
			skipped: true,
			warning: &Warning{Path: job.relPath, Reason: fmt.Sprintf("read error: %v", err)},
		}
	}
	sniff = sniff[:n]
	if bytes.IndexByte(sniff, 0) >= 0 {
		return fileOutcome{
			skipped: true,
			warning: &Warning{Path: job.relPath, Reason: "skipped binary file"},
		}
	}

	// Combine the already-read prefix with the remainder, bounded by maxSize.
	remainingLimit := maxSize - int64(n)
	if remainingLimit < 0 {
		remainingLimit = 0
	}
	reader := io.MultiReader(bytes.NewReader(sniff), io.LimitReader(f, remainingLimit))

	refs, err := ScanReader(reader, job.relPath, job.lang)
	if err != nil {
		return fileOutcome{
			refs:    refs,
			scanned: true,
			warning: &Warning{Path: job.relPath, Reason: fmt.Sprintf("scan warning: %v", err)},
		}
	}

	return fileOutcome{
		refs:    refs,
		scanned: true,
	}
}
