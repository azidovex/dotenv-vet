package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azidovex/dotenv-vet/internal/model"
)

func repoPath(t *testing.T, rel string) string {
	t.Helper()
	p := filepath.Join("..", "..", rel)
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("fixture %s not found: %v", p, err)
	}
	return p
}

func TestCLI_RootHelpVersionAndUnknown(t *testing.T) {
	var out, errBuf bytes.Buffer

	if code := run(nil, &out, &errBuf); code != model.ExitOK {
		t.Errorf("no-args exit = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "Usage:") {
		t.Errorf("expected Usage in stdout, got: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--version"}, &out, &errBuf); code != model.ExitOK {
		t.Errorf("--version exit = %d, want 0", code)
	}
	if !strings.HasPrefix(out.String(), "dotenv-vet ") {
		t.Errorf("unexpected version output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"does-not-exist"}, &out, &errBuf); code != model.ExitUsageError {
		t.Errorf("unknown command exit = %d, want 2", code)
	}
}

func TestCLI_Check_CleanAndBroken(t *testing.T) {
	cleanEnv := repoPath(t, "examples/clean-app/.env")
	brokenEnv := repoPath(t, "examples/broken-app/.env")

	// Clean app should pass with exit 0.
	var out, errBuf bytes.Buffer
	code := run([]string{"check", cleanEnv, "--no-color"}, &out, &errBuf)
	if code != model.ExitOK {
		t.Fatalf("check clean-app exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "PASS") {
		t.Errorf("expected PASS in output:\n%s", out.String())
	}

	// Broken app should fail with exit 1, flags AFTER positional arg.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", brokenEnv, "--format", "json"}, &out, &errBuf)
	if code != model.ExitFindings {
		t.Fatalf("check broken-app exit = %d, want 1\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
	}
	var rep model.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON from check: %v\n%s", err, out.String())
	}
	if rep.Summary.Errors == 0 {
		t.Errorf("expected >0 errors for broken-app, got %+v", rep.Summary)
	}

	// Same command with flags BEFORE positional arg should also work.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "--format", "sarif", brokenEnv}, &out, &errBuf)
	if code != model.ExitFindings {
		t.Fatalf("check broken-app (flags before) exit = %d, want 1", code)
	}
	if !strings.Contains(out.String(), `"version": "2.1.0"`) {
		t.Errorf("expected SARIF 2.1.0 output")
	}

	// Output to file.
	tmpOut := filepath.Join(t.TempDir(), "report.xml")
	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", cleanEnv, "-f", "junit", "--output", tmpOut}, &out, &errBuf)
	if code != model.ExitOK {
		t.Fatalf("check --output exit = %d, want 0", code)
	}
	data, err := os.ReadFile(tmpOut)
	if err != nil || !strings.Contains(string(data), "<testsuites") {
		t.Errorf("expected JUnit XML in %s, err=%v", tmpOut, err)
	}

	// Missing file returns exit 2.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", filepath.Join(t.TempDir(), "nope.env")}, &out, &errBuf)
	if code != model.ExitUsageError {
		t.Errorf("missing env file exit = %d, want 2", code)
	}
}

func TestCLI_Scan_CleanAndBroken(t *testing.T) {
	cleanDir := repoPath(t, "examples/clean-app")
	brokenDir := repoPath(t, "examples/broken-app")

	var out, errBuf bytes.Buffer
	code := run([]string{"scan", cleanDir, "--no-color"}, &out, &errBuf)
	if code != model.ExitOK {
		t.Fatalf("scan clean-app exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"scan", brokenDir, "--format", "json"}, &out, &errBuf)
	if code != model.ExitFindings {
		t.Fatalf("scan broken-app exit = %d, want 1\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "code/undefined-env") {
		t.Errorf("expected code/undefined-env finding in broken-app scan:\n%s", out.String())
	}
}

func TestCLI_Diff(t *testing.T) {
	cleanEnv := repoPath(t, "examples/clean-app/.env")
	cleanEx := repoPath(t, "examples/clean-app/.env.example")
	cleanSchema := repoPath(t, "examples/clean-app/.env.schema")

	var out, errBuf bytes.Buffer
	code := run([]string{"diff", cleanEnv, cleanEx, "--schema", cleanSchema, "--no-color"}, &out, &errBuf)
	if code != model.ExitOK {
		t.Fatalf("diff clean-app exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
	}

	// Wrong arg count returns exit 2.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"diff", cleanEnv}, &out, &errBuf); code != model.ExitUsageError {
		t.Errorf("diff with 1 arg exit = %d, want 2", code)
	}
}

func TestCLI_Secrets_CleanAndBroken(t *testing.T) {
	cleanDir := repoPath(t, "examples/clean-app")
	brokenDir := repoPath(t, "examples/broken-app")

	var out, errBuf bytes.Buffer
	code := run([]string{"secrets", cleanDir, "--no-color"}, &out, &errBuf)
	if code != model.ExitOK {
		t.Fatalf("secrets clean-app exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"secrets", brokenDir, "--format", "json"}, &out, &errBuf)
	if code != model.ExitFindings {
		t.Fatalf("secrets broken-app exit = %d, want 1\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
	}
	// Ensure no raw AWS key from broken-app/.env.example leaked into stdout.
	if strings.Contains(out.String(), "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("SECURITY VIOLATION: raw AWS key leaked in secrets output")
	}
}

func TestCLI_GenAndInit(t *testing.T) {
	cleanEnv := repoPath(t, "examples/clean-app/.env")

	var out, errBuf bytes.Buffer
	if code := run([]string{"gen-example", cleanEnv}, &out, &errBuf); code != model.ExitOK {
		t.Fatalf("gen-example exit = %d, stderr: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "API_KEY=YOUR_API_KEY_HERE") {
		t.Errorf("gen-example did not strip API_KEY:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"gen-schema", cleanEnv}, &out, &errBuf); code != model.ExitOK {
		t.Fatalf("gen-schema exit = %d, stderr: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "PORT=port required") {
		t.Errorf("gen-schema did not infer PORT=port:\n%s", out.String())
	}

	// Test init in a fresh temp directory with a .env file.
	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, ".env"), []byte("PORT=3000\nAPI_SECRET=supersecretvalue123456\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"init", tmpDir}, &out, &errBuf); code != model.ExitOK {
		t.Fatalf("init exit = %d, stderr: %s", code, errBuf.String())
	}
	schemaBytes, err := os.ReadFile(filepath.Join(tmpDir, ".env.schema"))
	if err != nil {
		t.Fatalf("init did not create .env.schema: %v", err)
	}
	if strings.Contains(string(schemaBytes), "supersecretvalue123456") {
		t.Errorf("SECURITY VIOLATION: raw secret leaked into init .env.schema")
	}
	if !fileExists(filepath.Join(tmpDir, ".dotenv-vet.toml")) {
		t.Errorf("init did not create .dotenv-vet.toml")
	}

	// Second init without --force should return exit 2.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"init", tmpDir}, &out, &errBuf); code != model.ExitUsageError {
		t.Errorf("second init without --force exit = %d, want 2", code)
	}

	// Second init with --force should succeed.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"init", tmpDir, "--force"}, &out, &errBuf); code != model.ExitOK {
		t.Errorf("second init with --force exit = %d, want 0", code)
	}
}

func TestCLI_Regression_LPH001_StrictJSONPassed(t *testing.T) {
	tmpDir := t.TempDir()
	dupEnv := filepath.Join(tmpDir, "dup.env")
	if err := os.WriteFile(dupEnv, []byte("PORT=8080\nPORT=9090\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := run([]string{"check", dupEnv, "--strict", "--format", "json"}, &out, &errBuf)
	if code != model.ExitFindings {
		t.Fatalf("expected exit 1 with --strict on duplicate warning, got %d", code)
	}
	var rep model.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if rep.Summary.Passed {
		t.Errorf("LPH-001 regression: JSON summary.passed must be false when --strict fails")
	}
}

func TestCLI_Regression_LPH002_SARIFSubdirURIs(t *testing.T) {
	brokenDir := repoPath(t, "examples/broken-app")

	// Test scan SARIF URIs include subdirectory prefix consistently.
	var out, errBuf bytes.Buffer
	code := run([]string{"scan", brokenDir, "--format", "sarif"}, &out, &errBuf)
	if code != model.ExitFindings {
		t.Fatalf("scan broken-app exit = %d, want 1", code)
	}
	for _, want := range []string{
		"examples/broken-app/app.go",
		"examples/broken-app/server.ts",
		"examples/broken-app/.env",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("LPH-002 regression: scan SARIF missing repo-relative URI %q in:\n%s", want, out.String())
		}
	}

	// Test secrets SARIF URIs include subdirectory prefix.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"secrets", brokenDir, "--format", "sarif"}, &out, &errBuf)
	if code != model.ExitFindings {
		t.Fatalf("secrets broken-app exit = %d, want 1", code)
	}
	if !strings.Contains(out.String(), "examples/broken-app/.env.example") {
		t.Errorf("LPH-002 regression: secrets SARIF missing examples/broken-app/.env.example in:\n%s", out.String())
	}
}

func TestCLI_Regression_LPH003_ConfigTOML(t *testing.T) {
	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, ".env"), []byte("PORT=8080\nPORT=9090\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgContent := `# test config
env = ".env"
schema = ".env.schema"
strict = true # fail on warnings
format = "json"
`
	if err := os.WriteFile(filepath.Join(tmpDir, ".dotenv-vet.toml"), []byte(cfgContent), 0o644); err != nil {
		t.Fatal(err)
	}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	// Without CLI flags, .dotenv-vet.toml should apply strict=true and format=json.
	var out, errBuf bytes.Buffer
	code := run([]string{"check"}, &out, &errBuf)
	if code != model.ExitFindings {
		t.Fatalf("LPH-003 regression: expected exit 1 from .dotenv-vet.toml strict=true, got %d\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
	}
	var rep model.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("LPH-003 regression: expected JSON output from .dotenv-vet.toml format=\"json\": %v\n%s", err, out.String())
	}
	if rep.Summary.Passed {
		t.Errorf("expected summary.passed=false when strict=true from config")
	}

	// Explicit CLI flags must override .dotenv-vet.toml.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "--strict=false", "--format", "table", "--no-color"}, &out, &errBuf)
	if code != model.ExitOK {
		t.Fatalf("expected explicit --strict=false to override config, got exit %d", code)
	}
	if !strings.Contains(out.String(), "PASS") {
		t.Errorf("expected table PASS output when --format table overrides config:\n%s", out.String())
	}
}

func TestCLI_Regression_LPH006_JUnitWarningStrict(t *testing.T) {
	tmpDir := t.TempDir()
	warnEnv := filepath.Join(tmpDir, "warn.env")
	if err := os.WriteFile(warnEnv, []byte("PORT=8080\nPORT=9090\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := run([]string{"check", warnEnv, "--format", "junit"}, &out, &errBuf)
	if code != model.ExitOK {
		t.Fatalf("expected exit 0 non-strict, got %d", code)
	}
	if !strings.Contains(out.String(), `failures="0"`) {
		t.Errorf("LPH-006 regression: expected failures=\"0\" in non-strict JUnit:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", warnEnv, "--strict", "--format", "junit"}, &out, &errBuf)
	if code != model.ExitFindings {
		t.Fatalf("expected exit 1 strict, got %d", code)
	}
	if !strings.Contains(out.String(), `failures="1"`) {
		t.Errorf("LPH-006 regression: expected failures=\"1\" in strict JUnit:\n%s", out.String())
	}
}

func TestCLI_ConfigCustomPatternsAndAllowlist(t *testing.T) {
	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, ".env"), []byte("INTERNAL_TOKEN=acme_AbCdEf123456\nPUBLIC_BUILD_ID=AKIAIOSFODNN7EXAMPLE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := "custom_patterns = [\n  '\\bacme_[A-Za-z0-9]{12}\\b', # internal prefix\n]\nallowlist_keys = [\"PUBLIC_BUILD_ID\"]\n"
	if err := os.WriteFile(filepath.Join(tmpDir, ".dotenv-vet.toml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	var out, errBuf bytes.Buffer
	code := run([]string{"secrets", ".env"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("exit = %d, want 1; stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "secret/custom-pattern") {
		t.Errorf("custom pattern finding missing: %s", out.String())
	}
	if strings.Contains(out.String(), "acme_AbCdEf123456") {
		t.Errorf("custom match leaked unredacted: %s", out.String())
	}
	if strings.Contains(out.String(), "PUBLIC_BUILD_ID") {
		t.Errorf("allowlisted key still reported: %s", out.String())
	}

	if err := os.WriteFile(".dotenv-vet.toml", []byte("custom_patterns = [\"acme_(\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"secrets", ".env"}, &out, &errBuf); code != 2 {
		t.Errorf("invalid regex: exit = %d, want 2; stderr=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", ".env"}, &out, &errBuf); code != 2 {
		t.Errorf("invalid regex on check: exit = %d, want 2; stderr=%s", code, errBuf.String())
	}
}

func TestLoadConfigStringArrays(t *testing.T) {
	dir := t.TempDir()
	cfg := "allowlist_keys = [\"A\", 'B']\nallowlist_paths = [\"fixtures/**\"]\ncustom_patterns = [\n  \"x[0-9]+\",\n  'y]+z',\n]\n"
	if err := os.WriteFile(filepath.Join(dir, ".dotenv-vet.toml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	c := loadConfig(dir)
	if c.Err != nil {
		t.Fatal(c.Err)
	}
	if strings.Join(c.AllowlistKeys, ",") != "A,B" || strings.Join(c.AllowlistPaths, ",") != "fixtures/**" {
		t.Errorf("allowlists = %v %v", c.AllowlistKeys, c.AllowlistPaths)
	}
	if len(c.CustomPatterns) != 2 || c.CustomPatterns[0] != "x[0-9]+" || c.CustomPatterns[1] != "y]+z" {
		t.Errorf("custom patterns = %q", c.CustomPatterns)
	}
}
