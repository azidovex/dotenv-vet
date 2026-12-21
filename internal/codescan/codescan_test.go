package codescan

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/azidovex/dotenv-vet/internal/model"
)

func TestDetectLanguage(t *testing.T) {
	tests := []struct {
		path string
		want string
	}{
		{"main.go", "go"},
		{"app.js", "javascript"},
		{"app.jsx", "javascript"},
		{"app.mjs", "javascript"},
		{"app.cjs", "javascript"},
		{"server.ts", "typescript"},
		{"Component.tsx", "typescript"},
		{"worker.py", "python"},
		{"lib.rs", "rust"},
		{"Dockerfile", "dockerfile"},
		{"Dockerfile.prod", "dockerfile"},
		{"api.dockerfile", "dockerfile"},
		{"docker-compose.yml", "yaml"},
		{"deploy.yaml", "yaml"},
		{"app.rb", "ruby"},
		{"run.sh", "shell"},
		{"setup.bash", "shell"},
		{"env.zsh", "shell"},
		{"index.php", "php"},
		{"App.java", "java"},
		{"Main.kt", "kotlin"},
		{"README.md", ""},
		{"image.png", ""},
		{".env", ""},
	}
	for _, tc := range tests {
		if got := DetectLanguage(tc.path); got != tc.want {
			t.Errorf("DetectLanguage(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

func TestScanReaderMultiLanguage(t *testing.T) {
	tests := []struct {
		name     string
		lang     string
		src      string
		wantKeys []string
	}{
		{
			name: "go",
			lang: "go",
			src: `package main
// os.Getenv("IGNORED_COMMENT")
func f() {
	a := os.Getenv("DB_URL")
	b, _ := os.LookupEnv("API_SECRET")
	c, _ := syscall.Getenv("SYS_FLAG")
	d := viper.GetString("REDIS_HOST")
	_ = viper.GetString("server.port")
	_, _, _, _ = a, b, c, d
}`,
			wantKeys: []string{"DB_URL", "API_SECRET", "SYS_FLAG", "REDIS_HOST"},
		},
		{
			name: "javascript_typescript",
			lang: "typescript",
			src: `// process.env.COMMENTED
const a = process.env.APP_URL;
const b = process.env["STRIPE_KEY"];
const c = process.env['SENTRY_DSN'];
const d = import.meta.env.VITE_API_BASE;
const e = Deno.env.get("DENO_TOKEN");
const f = Bun.env.BUN_PORT;
`,
			wantKeys: []string{"APP_URL", "STRIPE_KEY", "SENTRY_DSN", "VITE_API_BASE", "DENO_TOKEN", "BUN_PORT"},
		},
		{
			name: "python",
			lang: "python",
			src: `# os.getenv("COMMENTED")
a = os.environ["PY_DB"]
b = os.environ['PY_CACHE']
c = os.environ.get("PY_TOKEN", "default")
d = os.getenv('PY_DEBUG')
`,
			wantKeys: []string{"PY_DB", "PY_CACHE", "PY_TOKEN", "PY_DEBUG"},
		},
		{
			name: "rust",
			lang: "rust",
			src: `// env::var("COMMENTED")
let a = std::env::var("RUST_DB")?;
let b = env::var("RUST_PORT")?;
let c = env::var_os("RUST_HOME");
let d = option_env!("RUST_OPT");
let e = env!("RUST_REQ");
`,
			wantKeys: []string{"RUST_DB", "RUST_PORT", "RUST_HOME", "RUST_OPT", "RUST_REQ"},
		},
		{
			name: "dockerfile",
			lang: "dockerfile",
			src: `# ENV COMMENTED=1
FROM golang:1.24
ARG BUILD_VERSION=dev
ENV APP_PORT=8080 LOG_LEVEL=info
ENV LEGACY_VAR some_value
RUN echo "${DEPLOY_TOKEN}"
`,
			wantKeys: []string{"BUILD_VERSION", "APP_PORT", "LOG_LEVEL", "LEGACY_VAR", "DEPLOY_TOKEN"},
		},
		{
			name: "yaml",
			lang: "yaml",
			src: `# ${COMMENTED_VAR}
services:
  api:
    environment:
      - DB=${DATABASE_URL}
      - PORT=${APP_PORT:-8080}
      - HOST=$SERVICE_HOST # $INLINE_COMMENT
      - REF=$ref
`,
			wantKeys: []string{"DATABASE_URL", "APP_PORT", "SERVICE_HOST"},
		},
		{
			name: "ruby",
			lang: "ruby",
			src: `# ENV["COMMENTED_RB"]
db = ENV["RUBY_DB_URL"]
secret = ENV['RUBY_SECRET']
port = ENV.fetch("RUBY_PORT", "3000")
host = ENV.fetch('RUBY_HOST')
`,
			wantKeys: []string{"RUBY_DB_URL", "RUBY_SECRET", "RUBY_PORT", "RUBY_HOST"},
		},
		{
			name: "shell",
			lang: "shell",
			src: `#!/usr/bin/env bash
# echo "$COMMENTED_SH"
echo "${SH_API_KEY}"
port="${SH_PORT:-8080}"
curl "$SH_ENDPOINT" # $INLINE_IGNORED
echo "$1 $lowercase \$ESCAPED_VAR \${ESCAPED_BRACE}"
`,
			wantKeys: []string{"SH_API_KEY", "SH_PORT", "SH_ENDPOINT"},
		},
		{
			name: "php",
			lang: "php",
			src: `<?php
// getenv('COMMENTED_PHP')
# $_ENV['HASH_COMMENTED_PHP']
$db = getenv('PHP_DB_URL');
$key = getenv("PHP_API_KEY");
$env = $_ENV['PHP_ENV_SECRET'];
$srv = $_SERVER["PHP_SERVER_HOST"];
`,
			wantKeys: []string{"PHP_DB_URL", "PHP_API_KEY", "PHP_ENV_SECRET", "PHP_SERVER_HOST"},
		},
		{
			name: "java",
			lang: "java",
			src: `// System.getenv("COMMENTED_JAVA")
String url = System.getenv("JAVA_DB_URL");
String token = System.getenv("JAVA_TOKEN");
`,
			wantKeys: []string{"JAVA_DB_URL", "JAVA_TOKEN"},
		},
		{
			name: "kotlin",
			lang: "kotlin",
			src: `// System.getenv("COMMENTED_KT")
val secret = System.getenv("KT_SECRET")
`,
			wantKeys: []string{"KT_SECRET"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			refs, err := ScanReader(strings.NewReader(tc.src), "test."+tc.lang, tc.lang)
			if err != nil {
				t.Fatalf("ScanReader error: %v", err)
			}
			gotKeys := make([]string, 0, len(refs))
			for _, r := range refs {
				gotKeys = append(gotKeys, r.Key)
			}
			if len(gotKeys) != len(tc.wantKeys) {
				t.Fatalf("got keys %v, want %v", gotKeys, tc.wantKeys)
			}
			for i := range tc.wantKeys {
				if gotKeys[i] != tc.wantKeys[i] {
					t.Errorf("key[%d] = %q, want %q", i, gotKeys[i], tc.wantKeys[i])
				}
			}
		})
	}
}

func TestGitignoreMatcher(t *testing.T) {
	dir := t.TempDir()
	giPath := filepath.Join(dir, ".gitignore")
	content := strings.Join([]string{
		"# comment",
		"",
		"*.gen.go",
		"generated/",
		"/root_only.go",
		"logs/**/debug.go",
		"keep.gen.go",
		"!keep.gen.go",
		"file[0-9].go",
		`trailing\ `,
	}, "\n")
	if err := os.WriteFile(giPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	m := newGitignoreMatcher()
	if err := m.loadFile(giPath, ""); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		rel   string
		isDir bool
		want  bool
	}{
		{"foo.gen.go", false, true},
		{"sub/bar.gen.go", false, true},
		{"keep.gen.go", false, false},
		{"generated", true, true},
		{"generated", false, false},
		{"root_only.go", false, true},
		{"sub/root_only.go", false, false},
		{"logs/debug.go", false, true},
		{"logs/a/b/debug.go", false, true},
		{"file3.go", false, true},
		{"filex.go", false, false},
		{"main.go", false, false},
	}

	for _, tc := range tests {
		if got := m.Match(tc.rel, tc.isDir); got != tc.want {
			t.Errorf("Match(%q, isDir=%v) = %v, want %v", tc.rel, tc.isDir, got, tc.want)
		}
	}
}

func TestScanDirSecurityAndDoSGuards(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()

	// Normal file inside root.
	writeTestFile(t, filepath.Join(root, "main.go"), `package main
func main() { _ = os.Getenv("VALID_KEY") }
`)

	// File outside root that must NEVER be read via symlink.
	outsideFile := filepath.Join(outside, "escape.go")
	writeTestFile(t, outsideFile, `package main
func main() { _ = os.Getenv("ESCAPED_SECRET_KEY") }
`)
	if err := os.Symlink(outsideFile, filepath.Join(root, "escape_link.go")); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	// Symlink directory loop pointing back to root.
	if err := os.Symlink(root, filepath.Join(root, "loop_dir")); err != nil {
		t.Fatalf("symlink loop: %v", err)
	}

	// Binary file with NUL byte inside first 8KB.
	binData := append([]byte("os.Getenv(\"BIN_KEY\")\x00"), make([]byte, 100)...)
	writeTestFileBytes(t, filepath.Join(root, "binary.go"), binData)

	// Oversized file (exceeding custom MaxFileSize of 1024 bytes).
	bigData := strings.Repeat("// padding\n", 150) + `os.Getenv("OVERSIZED_KEY")`
	writeTestFile(t, filepath.Join(root, "oversized.go"), bigData)

	// Ignored directories.
	writeTestFile(t, filepath.Join(root, "node_modules", "pkg.js"), `process.env.IGNORED_NM`)
	writeTestFile(t, filepath.Join(root, "vendor", "dep.go"), `os.Getenv("IGNORED_VENDOR")`)
	writeTestFile(t, filepath.Join(root, ".git", "hook.go"), `os.Getenv("IGNORED_GIT")`)

	// .gitignore ignored file.
	writeTestFile(t, filepath.Join(root, ".gitignore"), "ignored_by_gi.go\n")
	writeTestFile(t, filepath.Join(root, "ignored_by_gi.go"), `os.Getenv("IGNORED_GI")`)

	// Unreadable file (skip permission assertion when running as root).
	unreadablePath := filepath.Join(root, "unreadable.go")
	writeTestFile(t, unreadablePath, `os.Getenv("UNREADABLE_KEY")`)
	if os.Geteuid() != 0 && runtime.GOOS != "windows" {
		if err := os.Chmod(unreadablePath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(unreadablePath, 0o600) })
	}

	res, err := ScanDir(context.Background(), root, Options{
		Workers:     4,
		MaxFileSize: 1024,
	})
	if err != nil {
		t.Fatalf("ScanDir error: %v", err)
	}

	foundKeys := make(map[string]bool)
	for _, ref := range res.Refs {
		foundKeys[ref.Key] = true
	}

	if !foundKeys["VALID_KEY"] {
		t.Errorf("expected VALID_KEY to be found; got %v", foundKeys)
	}
	for _, forbidden := range []string{
		"ESCAPED_SECRET_KEY",
		"BIN_KEY",
		"OVERSIZED_KEY",
		"IGNORED_NM",
		"IGNORED_VENDOR",
		"IGNORED_GIT",
		"IGNORED_GI",
	} {
		if foundKeys[forbidden] {
			t.Errorf("forbidden key %q should have been skipped", forbidden)
		}
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 && foundKeys["UNREADABLE_KEY"] {
		t.Errorf("unreadable file should have been skipped")
	}
	if res.FilesSkipped < 4 {
		t.Errorf("expected at least 4 skipped files, got %d", res.FilesSkipped)
	}
	if len(res.Warnings) == 0 {
		t.Errorf("expected warnings for skipped symlinks/binary/oversized files")
	}
}

func TestScanDirConcurrencyAndDeterminism(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 40; i++ {
		name := filepath.Join(root, "pkg", "file_"+string(rune('a'+i%26))+string(rune('0'+i/26))+".go")
		writeTestFile(t, name, `package pkg
func f() {
	_ = os.Getenv("SHARED_KEY")
	_ = os.LookupEnv("OTHER_KEY")
}
`)
	}

	first, err := ScanDir(context.Background(), root, Options{Workers: 6})
	if err != nil {
		t.Fatalf("first ScanDir: %v", err)
	}
	if first.FilesScanned != 40 {
		t.Fatalf("FilesScanned = %d, want 40", first.FilesScanned)
	}
	if len(first.Refs) != 80 {
		t.Fatalf("len(Refs) = %d, want 80", len(first.Refs))
	}

	second, err := ScanDir(context.Background(), root, Options{Workers: 2})
	if err != nil {
		t.Fatalf("second ScanDir: %v", err)
	}
	if len(second.Refs) != len(first.Refs) {
		t.Fatalf("non-deterministic ref count: %d vs %d", len(second.Refs), len(first.Refs))
	}
	for i := range first.Refs {
		if first.Refs[i] != second.Refs[i] {
			t.Fatalf("non-deterministic ordering at %d: %+v vs %+v", i, first.Refs[i], second.Refs[i])
		}
	}
}

func TestScanDirErrorsAndCancellation(t *testing.T) {
	if _, err := ScanDir(context.Background(), "/nonexistent/path/dotenv-vet", Options{}); err == nil {
		t.Error("expected error for nonexistent root")
	}

	f := filepath.Join(t.TempDir(), "file.go")
	writeTestFile(t, f, "package main\n")
	if _, err := ScanDir(context.Background(), f, Options{}); err == nil {
		t.Error("expected error when root is a file, not a directory")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := ScanDir(ctx, t.TempDir(), Options{})
	if err == nil {
		t.Error("expected context cancellation error")
	}
}

func TestCrossCheckAndExamples(t *testing.T) {
	// Test against repository examples/clean-app: should have ZERO findings!
	cleanRoot := filepath.Join("..", "..", "examples", "clean-app")
	cleanRes, err := ScanDir(context.Background(), cleanRoot, Options{})
	if err != nil {
		t.Fatalf("ScanDir(clean-app): %v", err)
	}
	cleanEnv := map[string]model.Location{
		"APP_ENV":       {File: ".env", Line: 2},
		"PORT":          {File: ".env", Line: 3},
		"DATABASE_URL":  {File: ".env", Line: 4},
		"API_KEY":       {File: ".env", Line: 5},
		"DEBUG":         {File: ".env", Line: 6},
		"MAX_WORKERS":   {File: ".env", Line: 7},
		"SUPPORT_EMAIL": {File: ".env", Line: 8},
	}
	cleanFindings := CrossCheck(cleanRes.Refs, cleanEnv, cleanEnv, nil)
	if len(cleanFindings) != 0 {
		t.Errorf("expected 0 findings on clean-app, got %+v", cleanFindings)
	}

	// Test against repository examples/broken-app: should flag STRIPE_WEBHOOK_SECRET,
	// REDIS_URLL (with suggestion for REDIS_URL), and unused LEGACY_UNUSED_FLAG.
	brokenRoot := filepath.Join("..", "..", "examples", "broken-app")
	brokenRes, err := ScanDir(context.Background(), brokenRoot, Options{})
	if err != nil {
		t.Fatalf("ScanDir(broken-app): %v", err)
	}
	brokenEnv := map[string]model.Location{
		"APP_ENV":            {File: ".env", Line: 2},
		"PORT":               {File: ".env", Line: 3},
		"REDIS_URL":          {File: ".env", Line: 4},
		"JWT_SECRET":         {File: ".env", Line: 5},
		"MAX_RETRIES":        {File: ".env", Line: 6},
		"ADMIN_EMAIL":        {File: ".env", Line: 7},
		"LEGACY_UNUSED_FLAG": {File: ".env", Line: 8},
	}
	brokenSchema := map[string]model.Location{
		"DATABASE_URL": {File: ".env.schema", Line: 4},
	}
	brokenFindings := CrossCheck(brokenRes.Refs, brokenEnv, brokenSchema, nil)

	byKey := make(map[string]model.Finding)
	for _, f := range brokenFindings {
		byKey[f.Key] = f
	}

	if f, ok := byKey["STRIPE_WEBHOOK_SECRET"]; !ok || f.RuleID != RuleUndefinedEnv || f.Severity != model.SeverityError {
		t.Errorf("expected undefined finding for STRIPE_WEBHOOK_SECRET, got %+v", f)
	}
	if f, ok := byKey["REDIS_URLL"]; !ok || f.RuleID != RuleUndefinedEnv || !strings.Contains(f.Hint, "REDIS_URL") {
		t.Errorf("expected undefined finding with REDIS_URL typo hint for REDIS_URLL, got %+v", f)
	}
	if f, ok := byKey["LEGACY_UNUSED_FLAG"]; !ok || f.RuleID != RuleUnusedEnv || f.Severity != model.SeverityWarning {
		t.Errorf("expected unused finding for LEGACY_UNUSED_FLAG, got %+v", f)
	}
	if _, ok := byKey["DATABASE_URL"]; ok {
		t.Errorf("DATABASE_URL is in schemaKeys so it should not be flagged as undefined")
	}
}

func TestCrossCheckIgnoreKeys(t *testing.T) {
	refs := []model.CodeRef{
		{Key: "PATH", File: "a.go", Line: 1, Language: "go", Expr: `os.Getenv("PATH")`},
		{Key: "NODE_ENV", File: "a.ts", Line: 2, Language: "typescript", Expr: `process.env.NODE_ENV`},
		{Key: "CUSTOM_IGNORED", File: "a.go", Line: 3, Language: "go", Expr: `os.Getenv("CUSTOM_IGNORED")`},
	}
	// Default ignores PATH & NODE_ENV; custom ignores CUSTOM_IGNORED -> 0 findings.
	findings := CrossCheck(refs, nil, nil, map[string]bool{"CUSTOM_IGNORED": true})
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings with ignoreKeys, got %+v", findings)
	}

	// Explicitly un-ignoring NODE_ENV should report it.
	findings = CrossCheck(refs, nil, nil, map[string]bool{"NODE_ENV": false, "CUSTOM_IGNORED": true})
	if len(findings) != 1 || findings[0].Key != "NODE_ENV" {
		t.Fatalf("expected NODE_ENV finding when un-ignored, got %+v", findings)
	}
}

func TestGitignoreEdgeCasesAndNested(t *testing.T) {
	// Nil matcher returns false.
	var nilMatcher *gitignoreMatcher
	if nilMatcher.Match("foo.go", false) {
		t.Error("nil matcher should not match")
	}

	root := t.TempDir()
	// Root .gitignore with escaped chars, ?, **, negated class, unclosed [, dir-only.
	writeTestFile(t, filepath.Join(root, ".gitignore"), strings.Join([]string{
		`\#hash.go`,
		`\!bang.go`,
		`q?.go`,
		`deep/**`,
		`[!0-9]char.go`,
		`unclosed[abc.go`,
		`esc\*star.go`,
		`skipdir/`,
		`   `,
		`!`,
		`/`,
	}, "\n"))
	writeTestFile(t, filepath.Join(root, "sub", ".gitignore"), "local_ignored.go\n")
	writeTestFile(t, filepath.Join(root, "sub", "local_ignored.go"), `os.Getenv("LOCAL_IGNORED")`)
	writeTestFile(t, filepath.Join(root, "sub", "kept.go"), `os.Getenv("SUB_KEPT")`)
	writeTestFile(t, filepath.Join(root, "skipdir", "inside.go"), `os.Getenv("SKIPDIR_KEY")`)
	writeTestFile(t, filepath.Join(root, "custom_skip", "inside.go"), `os.Getenv("CUSTOM_SKIP_KEY")`)
	writeTestFile(t, filepath.Join(root, "qa.go"), `os.Getenv("QA_IGNORED")`)
	writeTestFile(t, filepath.Join(root, "deep", "x", "y.go"), `os.Getenv("DEEP_IGNORED")`)
	writeTestFile(t, filepath.Join(root, "achar.go"), `os.Getenv("ACHAR_IGNORED")`)

	res, err := ScanDir(nil, root, Options{
		IgnoreDirs: []string{"custom_skip"},
	})
	if err != nil {
		t.Fatalf("ScanDir error: %v", err)
	}
	if len(res.Refs) != 1 || res.Refs[0].Key != "SUB_KEPT" {
		t.Fatalf("expected only SUB_KEPT, got %+v", res.Refs)
	}

	// With DisableGitignore, gitignored files are scanned.
	resNoGI, err := ScanDir(context.Background(), root, Options{
		DisableGitignore: true,
		IgnoreDirs:       []string{"custom_skip"},
	})
	if err != nil {
		t.Fatalf("ScanDir(DisableGitignore): %v", err)
	}
	if len(resNoGI.Refs) < 4 {
		t.Fatalf("expected >=4 refs with DisableGitignore, got %d", len(resNoGI.Refs))
	}
}

func TestExtractorEdgeCasesAndLevenshtein(t *testing.T) {
	// Unsupported language returns nil.
	refs, err := ScanReader(strings.NewReader("os.Getenv(\"X\")"), "a.txt", "")
	if err != nil || len(refs) != 0 {
		t.Fatalf("expected nil refs for empty lang, got %v, %v", refs, err)
	}
	refs, err = ScanReader(strings.NewReader("os.Getenv(\"X\")"), "a.txt", "unknown")
	if err != nil || len(refs) != 0 {
		t.Fatalf("expected nil refs for unknown lang, got %v, %v", refs, err)
	}

	// Duplicate references on the same line are deduplicated.
	goDup := `a := os.Getenv("DUP") + os.Getenv("DUP")`
	refs, err = ScanReader(strings.NewReader(goDup), "dup.go", "go")
	if err != nil || len(refs) != 1 {
		t.Fatalf("expected 1 deduped go ref, got %+v, err=%v", refs, err)
	}

	dockerDup := `ENV FOO=${FOO}`
	refs, err = ScanReader(strings.NewReader(dockerDup), "Dockerfile", "dockerfile")
	if err != nil || len(refs) != 1 {
		t.Fatalf("expected 1 deduped dockerfile ref, got %+v, err=%v", refs, err)
	}

	yamlDup := `val: ${BAR} $BAR`
	refs, err = ScanReader(strings.NewReader(yamlDup), "a.yml", "yaml")
	if err != nil || len(refs) != 1 {
		t.Fatalf("expected 1 deduped yaml ref, got %+v, err=%v", refs, err)
	}

	// Levenshtein empty-string edge cases & CrossCheck sorting stability.
	if levenshtein("", "abc") != 3 || levenshtein("abc", "") != 3 {
		t.Error("levenshtein empty string mismatch")
	}
	sortRefs := []model.CodeRef{
		{Key: "Z_KEY", File: "a.go", Line: 1, Language: "go", Expr: `os.Getenv("Z_KEY")`},
		{Key: "A_KEY", File: "a.go", Line: 1, Language: "go", Expr: `os.Getenv("A_KEY")`},
		{Key: "B_KEY", File: "a.go", Line: 2, Language: "go", Expr: `os.Getenv("B_KEY")`},
	}
	envKeys := map[string]model.Location{
		"UNUSED_B": {File: ".env", Line: 2},
		"UNUSED_A": {File: ".env", Line: 1},
	}
	findings := CrossCheck(sortRefs, envKeys, nil, nil)
	if len(findings) != 5 {
		t.Fatalf("expected 5 findings, got %d", len(findings))
	}
	if findings[0].Key != "A_KEY" || findings[1].Key != "Z_KEY" || findings[2].Key != "B_KEY" {
		t.Errorf("unexpected error finding order: %+v", findings[:3])
	}
	if findings[3].Key != "UNUSED_A" || findings[4].Key != "UNUSED_B" {
		t.Errorf("unexpected unused finding order: %+v", findings[3:])
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	writeTestFileBytes(t, path, []byte(content))
}

func writeTestFileBytes(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
