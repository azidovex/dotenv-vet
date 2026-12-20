package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/azidovex/dotenv-vet/internal/model"
)

// syntheticSecrets returns realistic-looking synthetic secrets that must NEVER
// appear in any CLI stdout, stderr, or generated output file.
func syntheticSecrets() []string {
	return []string{
		"AKIAIOSFODNN7EXAMPLE",
		"ghp_1234567890abcdefghijklmnopqrstuvWX99",
		"sk_" + "live_51AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
		"s3cr3tP4ssw0rd!99",
		"a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6",
	}
}

func assertNoSecretsLeaked(t *testing.T, context string, outputs ...string) {
	t.Helper()
	for _, secret := range syntheticSecrets() {
		for _, out := range outputs {
			if strings.Contains(out, secret) {
				t.Errorf("SECURITY VIOLATION (%s): raw secret %q leaked into output", context, secret[:4]+"...")
			}
		}
	}
}

func TestE2E_CompiledBinary(t *testing.T) {
	binName := "dotenv-vet"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)

	buildCmd := exec.Command("go", "build", "-ldflags", "-X main.version=v0.1.0-test", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	// version
	out, err := exec.Command(binPath, "version").CombinedOutput()
	if err != nil {
		t.Fatalf("binary version failed: %v\n%s", err, string(out))
	}
	if strings.TrimSpace(string(out)) != "dotenv-vet v0.1.0-test" {
		t.Errorf("version = %q, want %q", strings.TrimSpace(string(out)), "dotenv-vet v0.1.0-test")
	}

	// clean-app check -> exit 0
	cleanEnv := repoPath(t, "examples/clean-app/.env")
	out, err = exec.Command(binPath, "check", cleanEnv, "--no-color").CombinedOutput()
	if err != nil {
		t.Fatalf("binary check clean-app failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "PASS") {
		t.Errorf("expected PASS in output:\n%s", string(out))
	}

	// broken-app check -> exit 1
	brokenEnv := repoPath(t, "examples/broken-app/.env")
	cmd := exec.Command(binPath, "check", brokenEnv, "--format", "json")
	out, err = cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit for broken-app check, got 0:\n%s", string(out))
	}
	var exitErr *exec.ExitError
	if ok := asExitError(err, &exitErr); !ok || exitErr.ExitCode() != model.ExitFindings {
		t.Errorf("broken-app check exit = %v, want %d", err, model.ExitFindings)
	}
}

func asExitError(err error, target **exec.ExitError) bool {
	if ee, ok := err.(*exec.ExitError); ok {
		*target = ee
		return true
	}
	return false
}

func TestE2E_AllFormatsAndStrictRedaction(t *testing.T) {
	tmp := t.TempDir()
	envPath := filepath.Join(tmp, ".env")
	envBPath := filepath.Join(tmp, ".env.prod")
	schemaPath := filepath.Join(tmp, ".env.schema")

	envContent := strings.Join([]string{
		"PORT=notaport",
		"AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
		"GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvWX99",
		"STRIPE_API_KEY=" + "sk_" + "live_51AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
		"DATABASE_URL=postgres://admin:s3cr3tP4ssw0rd!99@db.internal:5432/app",
		"JWT_SECRET=a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6",
	}, "\n") + "\n"

	envBContent := strings.Join([]string{
		"PORT=8080",
		"AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
		"DATABASE_URL=postgres://admin:different_pw@db.prod:5432/app",
	}, "\n") + "\n"

	schemaContent := strings.Join([]string{
		"PORT=port required",
		"AWS_ACCESS_KEY_ID=string required secret",
		"GITHUB_TOKEN=string required secret",
		"STRIPE_API_KEY=string required secret",
		"DATABASE_URL=url required secret",
		"JWT_SECRET=string required secret",
	}, "\n") + "\n"

	if err := os.WriteFile(envPath, []byte(envContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envBPath, []byte(envBContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(schemaPath, []byte(schemaContent), 0o644); err != nil {
		t.Fatal(err)
	}

	formats := []string{"table", "json", "sarif", "junit"}

	for _, format := range formats {
		t.Run("check_"+format, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := run([]string{"check", envPath, "--format", format, "--no-color"}, &out, &errBuf)
			if code != model.ExitFindings {
				t.Fatalf("check (%s) exit = %d, want 1\nstdout:\n%s\nstderr:\n%s", format, code, out.String(), errBuf.String())
			}
			assertNoSecretsLeaked(t, "check/"+format, out.String(), errBuf.String())
			validateFormatOutput(t, format, out.Bytes())
		})

		t.Run("diff_"+format, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := run([]string{"diff", envPath, envBPath, "--schema", schemaPath, "--format", format, "--no-color"}, &out, &errBuf)
			if code != model.ExitFindings {
				t.Fatalf("diff (%s) exit = %d, want 1\nstdout:\n%s\nstderr:\n%s", format, code, out.String(), errBuf.String())
			}
			assertNoSecretsLeaked(t, "diff/"+format, out.String(), errBuf.String())
			validateFormatOutput(t, format, out.Bytes())
		})

		t.Run("secrets_"+format, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := run([]string{"secrets", tmp, "--format", format, "--no-color"}, &out, &errBuf)
			if code != model.ExitFindings {
				t.Fatalf("secrets (%s) exit = %d, want 1\nstdout:\n%s\nstderr:\n%s", format, code, out.String(), errBuf.String())
			}
			assertNoSecretsLeaked(t, "secrets/"+format, out.String(), errBuf.String())
			validateFormatOutput(t, format, out.Bytes())
		})
	}

	// Verify gen-example and gen-schema also redact all secrets.
	var out, errBuf bytes.Buffer
	if code := run([]string{"gen-example", envPath}, &out, &errBuf); code != model.ExitOK {
		t.Fatalf("gen-example exit = %d, stderr: %s", code, errBuf.String())
	}
	assertNoSecretsLeaked(t, "gen-example", out.String(), errBuf.String())

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"gen-schema", envPath}, &out, &errBuf); code != model.ExitOK {
		t.Fatalf("gen-schema exit = %d, stderr: %s", code, errBuf.String())
	}
	assertNoSecretsLeaked(t, "gen-schema", out.String(), errBuf.String())
}

func validateFormatOutput(t *testing.T, format string, data []byte) {
	t.Helper()
	switch format {
	case "json":
		var rep model.Report
		if err := json.Unmarshal(data, &rep); err != nil {
			t.Errorf("invalid JSON output: %v\n%s", err, string(data))
		}
	case "sarif":
		var sarif struct {
			Version string `json:"version"`
			Schema  string `json:"$schema"`
			Runs    []struct {
				Tool struct {
					Driver struct {
						Name  string `json:"name"`
						Rules []struct {
							ID string `json:"id"`
						} `json:"rules"`
					} `json:"driver"`
				} `json:"tool"`
				Results []struct {
					RuleID string `json:"ruleId"`
				} `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(data, &sarif); err != nil {
			t.Fatalf("invalid SARIF JSON: %v\n%s", err, string(data))
		}
		if sarif.Version != "2.1.0" {
			t.Errorf("SARIF version = %q, want 2.1.0", sarif.Version)
		}
		if len(sarif.Runs) != 1 || len(sarif.Runs[0].Results) == 0 {
			t.Errorf("SARIF expected 1 run with >0 results, got %d runs", len(sarif.Runs))
		}
		ruleSet := make(map[string]bool)
		for _, r := range sarif.Runs[0].Tool.Driver.Rules {
			ruleSet[r.ID] = true
		}
		for _, res := range sarif.Runs[0].Results {
			if !ruleSet[res.RuleID] {
				t.Errorf("SARIF result ruleId %q not declared in tool.driver.rules", res.RuleID)
			}
		}
	case "junit":
		var root struct {
			XMLName xml.Name `xml:"testsuites"`
		}
		if err := xml.Unmarshal(data, &root); err != nil {
			t.Errorf("invalid JUnit XML: %v\n%s", err, string(data))
		}
	case "table":
		if len(bytes.TrimSpace(data)) == 0 {
			t.Errorf("empty table output")
		}
	}
}

func TestE2E_ParserAndCLIEdgeCases(t *testing.T) {
	t.Run("empty_env_no_schema", func(t *testing.T) {
		tmp := t.TempDir()
		envPath := filepath.Join(tmp, ".env")
		if err := os.WriteFile(envPath, []byte(""), 0o644); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if code := run([]string{"check", envPath, "--no-color"}, &out, &errBuf); code != model.ExitOK {
			t.Errorf("empty .env check exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
		}
	})

	t.Run("bom_crlf_export_multiline", func(t *testing.T) {
		tmp := t.TempDir()
		envPath := filepath.Join(tmp, ".env")
		schemaPath := filepath.Join(tmp, ".env.schema")

		// UTF-8 BOM + CRLF + export + multiline quoted value.
		envData := "\xEF\xBB\xBF" +
			"export APP_NAME=\"my-app\"\r\n" +
			"PORT=8080\r\n" +
			"WELCOME_MSG=\"hello\r\nworld\"\r\n"
		schemaData := "APP_NAME=string required\nPORT=port required\nWELCOME_MSG=string required\n"

		if err := os.WriteFile(envPath, []byte(envData), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(schemaPath, []byte(schemaData), 0o644); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		if code := run([]string{"check", envPath, "--no-color"}, &out, &errBuf); code != model.ExitOK {
			t.Errorf("BOM/CRLF/export/multiline check exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
		}
	})

	t.Run("duplicates_with_and_without_allow", func(t *testing.T) {
		tmp := t.TempDir()
		envPath := filepath.Join(tmp, ".env")
		if err := os.WriteFile(envPath, []byte("PORT=8080\nPORT=9090\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Without --allow-duplicates and with --strict -> exit 1 (warning promoted).
		var out, errBuf bytes.Buffer
		if code := run([]string{"check", envPath, "--strict", "--format", "json"}, &out, &errBuf); code != model.ExitFindings {
			t.Errorf("duplicate strict check exit = %d, want 1\nstdout:\n%s", code, out.String())
		}
		if !strings.Contains(out.String(), "ENV002") {
			t.Errorf("expected ENV002 for duplicate key, got:\n%s", out.String())
		}

		// With --allow-duplicates -> exit 0.
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"check", envPath, "--allow-duplicates", "--strict", "--no-color"}, &out, &errBuf); code != model.ExitOK {
			t.Errorf("duplicate --allow-duplicates exit = %d, want 0\nstdout:\n%s", code, out.String())
		}
	})

	t.Run("missing_explicit_schema_and_invalid_schema", func(t *testing.T) {
		tmp := t.TempDir()
		envPath := filepath.Join(tmp, ".env")
		if err := os.WriteFile(envPath, []byte("PORT=8080\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		code := run([]string{"check", envPath, "--schema", filepath.Join(tmp, "missing.schema")}, &out, &errBuf)
		if code != model.ExitUsageError {
			t.Errorf("missing explicit --schema exit = %d, want 2", code)
		}

		badSchema := filepath.Join(tmp, ".env.schema")
		if err := os.WriteFile(badSchema, []byte("PORT=not_a_real_type\nINVALID LINE WITHOUT EQUALS\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errBuf.Reset()
		code = run([]string{"check", envPath, "--schema", badSchema, "--format", "json"}, &out, &errBuf)
		if code != model.ExitFindings {
			t.Errorf("invalid schema exit = %d, want 1\nstdout:\n%s", code, out.String())
		}
		if !strings.Contains(out.String(), "SCH000") {
			t.Errorf("expected SCH000 for invalid schema syntax:\n%s", out.String())
		}
	})

	t.Run("check_with_example_and_dir", func(t *testing.T) {
		cleanDir := repoPath(t, "examples/clean-app")
		cleanEnv := filepath.Join(cleanDir, ".env")
		cleanEx := filepath.Join(cleanDir, ".env.example")

		var out, errBuf bytes.Buffer
		code := run([]string{"check", cleanEnv, "--example", cleanEx, "--dir", cleanDir, "--no-color"}, &out, &errBuf)
		if code != model.ExitOK {
			t.Errorf("check --example --dir on clean-app exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
		}
	})

	t.Run("binary_files_and_symlinks", func(t *testing.T) {
		tmp := t.TempDir()
		if err := os.WriteFile(filepath.Join(tmp, ".env"), []byte("APP_PORT=8080\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// Binary file with NUL bytes and a fake env ref + fake secret.
		binData := append([]byte{0x00, 0x01, 0x02, 0x00}, []byte("os.Getenv(\"MISSING_BIN_VAR\") AKIAIOSFODNN7EXAMPLE")...)
		if err := os.WriteFile(filepath.Join(tmp, "blob.go"), binData, 0o644); err != nil {
			t.Fatal(err)
		}
		// Valid Go file referencing APP_PORT.
		if err := os.WriteFile(filepath.Join(tmp, "main.go"), []byte("package main\nimport \"os\"\nvar _ = os.Getenv(\"APP_PORT\")\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// Symlink loop and symlink to external file (Unix).
		if runtime.GOOS != "windows" {
			_ = os.Symlink(tmp, filepath.Join(tmp, "loop_dir"))
			_ = os.Symlink("/etc/passwd", filepath.Join(tmp, "escape.env"))
		}

		var out, errBuf bytes.Buffer
		if code := run([]string{"scan", tmp, "--workers", "2", "--no-color"}, &out, &errBuf); code != model.ExitOK {
			t.Errorf("scan with binary/symlinks exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
		}

		out.Reset()
		errBuf.Reset()
		if code := run([]string{"secrets", tmp, "--no-color"}, &out, &errBuf); code != model.ExitOK {
			t.Errorf("secrets with binary/symlinks exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
		}
	})

	t.Run("secrets_single_file_and_nongit_staged", func(t *testing.T) {
		tmp := t.TempDir()
		f := filepath.Join(tmp, "config.env")
		if err := os.WriteFile(f, []byte("AWS_KEY=AKIAIOSFODNN7EXAMPLE\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		if code := run([]string{"secrets", f, "--format", "json"}, &out, &errBuf); code != model.ExitFindings {
			t.Errorf("secrets single file exit = %d, want 1", code)
		}
		assertNoSecretsLeaked(t, "secrets/single-file", out.String(), errBuf.String())

		// --staged on a non-git temp dir should cleanly return exit 2.
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"secrets", tmp, "--staged"}, &out, &errBuf); code != model.ExitUsageError {
			t.Errorf("secrets --staged on non-git dir exit = %d, want 2\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
		}
	})

	t.Run("scan_ignore_flag_and_errors", func(t *testing.T) {
		brokenDir := repoPath(t, "examples/broken-app")
		var out, errBuf bytes.Buffer
		// Ignore both undefined vars in broken-app so only warnings remain (exit 0 without --strict).
		code := run([]string{"scan", brokenDir, "--ignore", "REDIS_URLL,STRIPE_WEBHOOK_SECRET", "--format", "json"}, &out, &errBuf)
		if code != model.ExitOK {
			t.Errorf("scan --ignore exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
		}

		// Invalid format -> exit 2.
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"scan", brokenDir, "--format", "yaml"}, &out, &errBuf); code != model.ExitUsageError {
			t.Errorf("invalid format exit = %d, want 2", code)
		}
	})

	t.Run("init_from_code_and_empty_dir", func(t *testing.T) {
		// From source code (no .env).
		codeDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(codeDir, "app.go"), []byte("package main\nimport \"os\"\nvar _ = os.Getenv(\"CUSTOM_API_KEY\")\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if code := run([]string{"init", codeDir}, &out, &errBuf); code != model.ExitOK {
			t.Fatalf("init from code exit = %d, stderr: %s", code, errBuf.String())
		}
		schemaBytes, err := os.ReadFile(filepath.Join(codeDir, ".env.schema"))
		if err != nil || !strings.Contains(string(schemaBytes), "CUSTOM_API_KEY") {
			t.Errorf("init from code did not infer CUSTOM_API_KEY, err=%v:\n%s", err, string(schemaBytes))
		}

		// From empty dir (starter template).
		emptyDir := t.TempDir()
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"init", emptyDir}, &out, &errBuf); code != model.ExitOK {
			t.Fatalf("init empty dir exit = %d, stderr: %s", code, errBuf.String())
		}
		starter, err := os.ReadFile(filepath.Join(emptyDir, ".env.schema"))
		if err != nil || !strings.Contains(string(starter), "APP_ENV=") {
			t.Errorf("init empty dir did not write starter template: %s", string(starter))
		}

		// Non-existent dir -> exit 2.
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"init", filepath.Join(emptyDir, "nope")}, &out, &errBuf); code != model.ExitUsageError {
			t.Errorf("init missing dir exit = %d, want 2", code)
		}
	})

	t.Run("gen_output_files_and_help_flags", func(t *testing.T) {
		cleanEnv := repoPath(t, "examples/clean-app/.env")
		tmp := t.TempDir()
		exOut := filepath.Join(tmp, ".env.example")
		scOut := filepath.Join(tmp, ".env.schema")

		var out, errBuf bytes.Buffer
		if code := run([]string{"gen-example", cleanEnv, "-o", exOut}, &out, &errBuf); code != model.ExitOK {
			t.Fatalf("gen-example -o exit = %d, stderr: %s", code, errBuf.String())
		}
		if !fileExists(exOut) {
			t.Errorf("gen-example did not write %s", exOut)
		}

		if code := run([]string{"gen-schema", cleanEnv, "--output", scOut}, &out, &errBuf); code != model.ExitOK {
			t.Fatalf("gen-schema --output exit = %d, stderr: %s", code, errBuf.String())
		}
		if !fileExists(scOut) {
			t.Errorf("gen-schema did not write %s", scOut)
		}

		// Subcommand --help returns exit 0.
		for _, sub := range []string{"check", "scan", "diff", "secrets", "init", "gen-example", "gen-schema"} {
			out.Reset()
			errBuf.Reset()
			if code := run([]string{sub, "--help"}, &out, &errBuf); code != model.ExitOK {
				t.Errorf("%s --help exit = %d, want 0", sub, code)
			}
		}

		// Unknown flag returns exit 2.
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"check", "--definitely-unknown-flag"}, &out, &errBuf); code != model.ExitUsageError {
			t.Errorf("unknown flag exit = %d, want 2", code)
		}
	})
}

// buildSyntheticRepo creates 1,000 multi-language source files across 20
// subdirectories and 500 env keys in .env and .env.schema.
func buildSyntheticRepo(b *testing.B) (dir, envPath, schemaPath string) {
	b.Helper()
	dir = b.TempDir()

	const numKeys = 500
	const numFiles = 1000

	var envBuf, schemaBuf strings.Builder
	for i := 0; i < numKeys; i++ {
		key := fmt.Sprintf("SVC_KEY_%03d", i)
		switch i % 5 {
		case 0:
			fmt.Fprintf(&envBuf, "%s=%d\n", key, 8000+(i%1000))
			fmt.Fprintf(&schemaBuf, "%s=port required\n", key)
		case 1:
			fmt.Fprintf(&envBuf, "%s=true\n", key)
			fmt.Fprintf(&schemaBuf, "%s=bool required\n", key)
		case 2:
			fmt.Fprintf(&envBuf, "%s=https://service-%d.example.com/api\n", key, i)
			fmt.Fprintf(&schemaBuf, "%s=url required\n", key)
		case 3:
			fmt.Fprintf(&envBuf, "%s=user%d@example.com\n", key, i)
			fmt.Fprintf(&schemaBuf, "%s=email required\n", key)
		default:
			fmt.Fprintf(&envBuf, "%s=value_%03d_safe_config\n", key, i)
			fmt.Fprintf(&schemaBuf, "%s=string required\n", key)
		}
	}

	envPath = filepath.Join(dir, ".env")
	schemaPath = filepath.Join(dir, ".env.schema")
	if err := os.WriteFile(envPath, []byte(envBuf.String()), 0o644); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(schemaPath, []byte(schemaBuf.String()), 0o644); err != nil {
		b.Fatal(err)
	}

	for d := 0; d < 20; d++ {
		sub := filepath.Join(dir, fmt.Sprintf("pkg_%02d", d))
		if err := os.MkdirAll(sub, 0o755); err != nil {
			b.Fatal(err)
		}
	}

	for i := 0; i < numFiles; i++ {
		sub := filepath.Join(dir, fmt.Sprintf("pkg_%02d", i%20))
		k1 := fmt.Sprintf("SVC_KEY_%03d", i%numKeys)
		k2 := fmt.Sprintf("SVC_KEY_%03d", (i+7)%numKeys)

		var filename, content string
		switch i % 6 {
		case 0:
			filename = fmt.Sprintf("mod_%04d.go", i)
			content = fmt.Sprintf("package pkg\nimport \"os\"\nfunc f%d() (string, string) {\n\treturn os.Getenv(%q), os.Getenv(%q)\n}\n", i, k1, k2)
		case 1:
			filename = fmt.Sprintf("mod_%04d.ts", i)
			content = fmt.Sprintf("export const cfg%d = {\n  a: process.env.%s,\n  b: process.env[%q],\n};\n", i, k1, k2)
		case 2:
			filename = fmt.Sprintf("mod_%04d.py", i)
			content = fmt.Sprintf("import os\nA_%d = os.getenv(%q)\nB_%d = os.environ[%q]\n", i, k1, i, k2)
		case 3:
			filename = fmt.Sprintf("mod_%04d.rs", i)
			content = fmt.Sprintf("pub fn cfg_%d() -> (String, String) {\n    (std::env::var(%q).unwrap(), std::env::var(%q).unwrap())\n}\n", i, k1, k2)
		case 4:
			filename = fmt.Sprintf("service_%04d.yaml", i)
			content = fmt.Sprintf("service:\n  env:\n    A: ${%s}\n    B: ${%s}\n", k1, k2)
		default:
			filename = fmt.Sprintf("Dockerfile.%04d", i)
			content = fmt.Sprintf("FROM alpine:3.20\nENV %s=default\nRUN echo ${%s}\n", k1, k2)
		}

		if err := os.WriteFile(filepath.Join(sub, filename), []byte(content), 0o644); err != nil {
			b.Fatal(err)
		}
	}

	return dir, envPath, schemaPath
}

func BenchmarkScan1000Files(b *testing.B) {
	dir, _, _ := buildSyntheticRepo(b)
	args := []string{"scan", dir, "--format", "json"}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if code := run(args, io.Discard, io.Discard); code != model.ExitOK {
			b.Fatalf("scan exit = %d, want 0", code)
		}
	}
	b.StopTimer()
	if secs := b.Elapsed().Seconds(); secs > 0 {
		b.ReportMetric(float64(b.N*1000)/secs, "files/sec")
	}
}

func BenchmarkCheck500Keys(b *testing.B) {
	_, envPath, schemaPath := buildSyntheticRepo(b)
	args := []string{"check", envPath, "--schema", schemaPath, "--format", "json"}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if code := run(args, io.Discard, io.Discard); code != model.ExitOK {
			b.Fatalf("check exit = %d, want 0", code)
		}
	}
}

func BenchmarkSecrets500Keys(b *testing.B) {
	_, envPath, _ := buildSyntheticRepo(b)
	args := []string{"secrets", envPath, "--format", "json"}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if code := run(args, io.Discard, io.Discard); code != model.ExitOK {
			b.Fatalf("secrets exit = %d, want 0", code)
		}
	}
}
