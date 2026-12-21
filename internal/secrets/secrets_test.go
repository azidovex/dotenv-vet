package secrets

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azidovex/dotenv-vet/internal/model"
)

func TestShannonEntropy(t *testing.T) {
	if got := ShannonEntropy(""); got != 0 {
		t.Errorf("ShannonEntropy('') = %v, want 0", got)
	}
	if got := ShannonEntropy("aaaaaaaaaaaa"); got != 0 {
		t.Errorf("ShannonEntropy(repeated) = %v, want 0", got)
	}
	hexEnt := ShannonEntropy("a9f8d7c6b5e4f3a2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6")
	if hexEnt < 3.5 || hexEnt > 4.01 {
		t.Errorf("ShannonEntropy(48-char hex) = %v, expected in [3.5, 4.0]", hexEnt)
	}
	randEnt := ShannonEntropy("9fK2mP7xQ4vL8nR1wZ6cB3yT5hJ0dS9a")
	if randEnt < 4.5 {
		t.Errorf("ShannonEntropy(random alnum) = %v, expected >= 4.5", randEnt)
	}
}

func TestPlaceholderAndSafeValueFiltering(t *testing.T) {
	placeholders := []string{
		"",
		"changeme",
		"your-api-key-here",
		"your_secret_value",
		"dev-local-api-key",
		"dev-placeholder",
		"example-token-1234567890",
		"<insert-token>",
		"${API_KEY}",
		"xxxxxxxxxxxxxxxxxxxx",
		"xxx",
	}
	for _, p := range placeholders {
		if !IsPlaceholder(p) {
			t.Errorf("IsPlaceholder(%q) = false, want true", p)
		}
	}

	safeValues := []string{
		"550e8400-e29b-41d4-a716-446655440000",
		"https://api.example.com/v1/users/profile",
		"postgres://localhost:5432/clean_app",
		"/usr/local/bin/dotenv-vet",
		"./config/app.yaml",
		"support@example.com",
		"8080",
	}
	for _, s := range safeValues {
		if !IsSafeValue(s) {
			t.Errorf("IsSafeValue(%q) = false, want true", s)
		}
	}
}

func TestCuratedPatternsAndStrictRedaction(t *testing.T) {
	// Construct synthetic test tokens via string concatenation so static
	// secret scanners do not misidentify test fixtures as live credentials.
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	ghToken := "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"
	ghPat := "github_pat_" + "11ABCDEFG0123456789_abcdef0123456789"
	stripeLive := "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUvWx"
	stripeTest := "sk_" + "test_" + "51AbCdEfGhIjKlMnOpQrStUvWx"
	openaiKey := "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
	slackToken := "xox" + "b-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOp"
	gcpKey := "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"
	jwtToken := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
		"eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QifQ." +
		"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	dbPass := "S3cr3tP4ssw0rd99!"
	dbURL := "postgres://admin:" + dbPass + "@prod-db.internal:5432/app"
	hexSecret := "a9f8d7c6b5e4f3a2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6"
	randSecret := "9fK2mP7xQ4vL8nR1wZ6cB3yT5hJ0dS9a"
	pemHeader := "-----BEGIN RSA " + "PRIVATE KEY-----"

	cases := []struct {
		name         string
		line         string
		wantRule     string
		forbiddenRaw string
	}{
		{"aws", "AWS_ACCESS_KEY_ID=" + awsKey, RuleAWSAccessKey, awsKey},
		{"github_ghp", "GITHUB_TOKEN=" + ghToken, RuleGitHubToken, ghToken},
		{"github_pat", "GH_PAT=" + ghPat, RuleGitHubToken, ghPat},
		{"stripe_live", "STRIPE_KEY=" + stripeLive, RuleStripeKey, stripeLive},
		{"stripe_test", "STRIPE_TEST=" + stripeTest, RuleStripeKey, stripeTest},
		{"openai", "OPENAI_API_KEY=" + openaiKey, RuleOpenAIKey, openaiKey},
		{"slack", "SLACK_TOKEN=" + slackToken, RuleSlackToken, slackToken},
		{"gcp", "GCP_KEY=" + gcpKey, RuleGCPAPIKey, gcpKey},
		{"jwt", "AUTH_JWT=" + jwtToken, RuleJWT, jwtToken},
		{"db_url", "DATABASE_URL=" + dbURL, RuleDatabaseURL, dbPass},
		{"hex_secret", "JWT_SECRET=" + hexSecret, RuleHighEntropy, hexSecret},
		{"alnum_secret", "APP_API_KEY=" + randSecret, RuleHighEntropy, randSecret},
		{"pem_key", pemHeader, RulePrivateKey, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := ScanContent(".env.test", []byte(tc.line+"\n"), Options{})
			if len(findings) == 0 {
				t.Fatalf("expected finding for %s, got none", tc.name)
			}
			matchedRule := false
			for _, f := range findings {
				if f.RuleID == tc.wantRule {
					matchedRule = true
				}
				assertNoRawSecret(t, f, tc.forbiddenRaw)
			}
			if !matchedRule {
				t.Errorf("expected rule %q, got %+v", tc.wantRule, findings)
			}
		})
	}
}

func TestInlineSuppression(t *testing.T) {
	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	content := "AWS_ACCESS_KEY_ID=" + secret + " # dotenv-vet:ignore-secret\n" +
		"OTHER_KEY=" + secret + " # dotenv-vet:ignore\n"
	findings := ScanContent(".env.example", []byte(content), Options{})
	if len(findings) != 0 {
		t.Fatalf("expected suppressed lines to yield 0 findings, got %+v", findings)
	}
}

func TestScanEnvFileAndRepoExamples(t *testing.T) {
	// Clean app .env and .env.example should produce 0 secret findings.
	cleanEnvFindings, err := ScanFile(filepath.Join("..", "..", "examples", "clean-app", ".env"), Options{})
	if err != nil {
		t.Fatalf("ScanFile(clean .env): %v", err)
	}
	if len(cleanEnvFindings) != 0 {
		t.Errorf("expected 0 secret findings on clean-app/.env, got %+v", cleanEnvFindings)
	}

	cleanExFindings, err := ScanFile(filepath.Join("..", "..", "examples", "clean-app", ".env.example"), Options{})
	if err != nil {
		t.Fatalf("ScanFile(clean .env.example): %v", err)
	}
	if len(cleanExFindings) != 0 {
		t.Errorf("expected 0 secret findings on clean-app/.env.example, got %+v", cleanExFindings)
	}

	// Broken app .env.example intentionally contains DB URL password, high-entropy JWT_SECRET, and AWS key.
	brokenExFindings, err := ScanFile(filepath.Join("..", "..", "examples", "broken-app", ".env.example"), Options{})
	if err != nil {
		t.Fatalf("ScanFile(broken .env.example): %v", err)
	}
	rules := make(map[string]bool)
	for _, f := range brokenExFindings {
		rules[f.RuleID] = true
		assertNoRawSecret(t, f, "S3cr3tP4ssw0rd99!")
		assertNoRawSecret(t, f, "a9f8d7c6b5e4f3a2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6")
		assertNoRawSecret(t, f, "AKIAIOSFODNN7EXAMPLE")
	}
	for _, want := range []string{RuleDatabaseURL, RuleHighEntropy, RuleAWSAccessKey} {
		if !rules[want] {
			t.Errorf("expected rule %q on broken-app/.env.example, got %+v", want, brokenExFindings)
		}
	}

	// Direct ScanEnvFile check.
	env := &model.EnvFile{
		Path: ".env",
		Entries: []model.EnvEntry{
			{Key: "SAFE_KEY", Value: "dev-local-api-key", Line: 1},
			{Key: "SUPPRESSED", Value: "AKIAIOSFODNN7EXAMPLE", Line: 2, Comment: "dotenv-vet:ignore-secret"},
			{Key: "REAL_LEAK", Value: "AKIAIOSFODNN7EXAMPLE", Line: 3},
		},
	}
	envFindings := ScanEnvFile(env)
	if len(envFindings) != 1 || envFindings[0].Key != "REAL_LEAK" {
		t.Fatalf("ScanEnvFile got %+v, want single REAL_LEAK finding", envFindings)
	}
	assertNoRawSecret(t, envFindings[0], "AKIAIOSFODNN7EXAMPLE")
}

func TestScanDirSafetyAndConcurrency(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()

	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	if err := os.WriteFile(filepath.Join(root, ".env.test"), []byte("KEY="+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Symlink outside root must be skipped.
	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("OUT="+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(root, "escape.txt")); err != nil {
		t.Fatal(err)
	}
	// Binary file must be skipped.
	if err := os.WriteFile(filepath.Join(root, "bin.dat"), []byte("KEY="+secret+"\x00\x01"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Ignored directory must be skipped.
	if err := os.MkdirAll(filepath.Join(root, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "node_modules", "leak.js"), []byte("KEY="+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Oversized file must be skipped.
	big := strings.Repeat("a\n", 600) + "KEY=" + secret + "\n"
	if err := os.WriteFile(filepath.Join(root, "big.txt"), []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}

	findings, err := ScanDir(context.Background(), root, Options{
		Workers:     4,
		MaxFileSize: 512,
	})
	if err != nil {
		t.Fatalf("ScanDir error: %v", err)
	}
	if len(findings) != 1 || findings[0].Location.File != ".env.test" {
		t.Fatalf("expected only .env.test finding, got %+v", findings)
	}
	assertNoRawSecret(t, findings[0], secret)
}

func TestScanStaged(t *testing.T) {
	// Non-git directory must fail gracefully.
	nonGit := t.TempDir()
	if _, err := ScanStaged(context.Background(), nonGit); err == nil {
		t.Fatal("expected error for non-git directory")
	}

	// Skip git repo test only if git binary is absent.
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}

	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "app.env"), []byte("PORT=8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "app.env")
	runGit("commit", "-m", "initial")

	// Stage a new secret on line 2.
	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	if err := os.WriteFile(filepath.Join(repo, "app.env"), []byte("PORT=8080\nAWS_ACCESS_KEY_ID="+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "app.env")

	findings, err := ScanStaged(context.Background(), repo)
	if err != nil {
		t.Fatalf("ScanStaged error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 staged finding, got %+v", findings)
	}
	if findings[0].Location.File != "app.env" || findings[0].Location.Line != 2 {
		t.Errorf("unexpected location: %+v, want app.env:2", findings[0].Location)
	}
	assertNoRawSecret(t, findings[0], secret)
}

func TestEdgeCasesAndSorting(t *testing.T) {
	// Entropy / helper edge cases.
	if IsSensitiveKey("") || IsSensitiveKey("APP_PORT") {
		t.Error("empty or APP_PORT should not be sensitive")
	}
	if !IsSafeValue("") || !IsSafeValue("https://user@host.example.com/path") {
		t.Error("empty string and passwordless URL should be safe")
	}
	if isRepeatedChar("aa") {
		t.Error("2-char string should not be treated as repeated placeholder")
	}
	if !isTemplateValue("") || !isTemplateValue("${VAR}") {
		t.Error("empty and template values should be detected")
	}

	// Non-sensitive key with very high entropy (>=4.8, len>=24) -> Warning.
	// Sensitive key with low entropy -> no finding.
	// Quoted values, inline comments, placeholder DB password, PEM with key.
	highEntVal := "aB3$cD5!eF7@gH9#iJ2%kL4^mN6&oP8*"
	content := strings.Join([]string{
		`RANDOM_BLOB="` + highEntVal + `"`,
		`APP_SECRET='notrandomnotrandomnotrandom'`,
		"DATABASE_URL=postgres://admin:${DB_PASS}@localhost:5432/app",
		"DATABASE_URL2=postgres://admin:changeme@localhost:5432/app",
		"PRIVATE_KEY=-----BEGIN PRIVATE KEY-----",
		"STRIPE_TEST=sk_" + "test_" + "51AbCdEfGhIjKlMnOpQrStUvWx # trailing comment",
		"AWS_B=AKIA" + "IOSFODNN7EXAMPLE",
		"AWS_A=AKIA" + "IOSFODNN7EXAMPLE",
	}, "\n")
	findings := ScanContent("edge.env", []byte(content), Options{})
	if len(findings) != 5 {
		t.Fatalf("expected 5 findings, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		assertNoRawSecret(t, f, highEntVal)
		assertNoRawSecret(t, f, "AKIAIOSFODNN7EXAMPLE")
	}

	// Empty / binary content and nil EnvFile.
	if got := ScanEnvFile(nil); got != nil {
		t.Errorf("ScanEnvFile(nil) = %v, want nil", got)
	}
	if got := ScanEnvFile(&model.EnvFile{Path: ".env", Entries: []model.EnvEntry{{Key: "EMPTY", Value: ""}}}); len(got) != 0 {
		t.Errorf("ScanEnvFile(empty entry) = %v, want 0", got)
	}
	if got := ScanContent("empty.env", nil, Options{}); got != nil {
		t.Errorf("ScanContent(nil) = %v, want nil", got)
	}
	if got := ScanContent("bin.dat", []byte("AKIAIOSFODNN7EXAMPLE\x00"), Options{}); got != nil {
		t.Errorf("ScanContent(binary) = %v, want nil", got)
	}

	// ScanFile errors and directory skipping.
	if _, err := ScanFile("/nonexistent/dotenv-vet/file", Options{}); err == nil {
		t.Error("expected error for nonexistent file")
	}
	if got, err := ScanFile(t.TempDir(), Options{}); err != nil || len(got) != 0 {
		t.Errorf("ScanFile(dir) = (%v, %v), want (nil, nil)", got, err)
	}

	// ScanDir errors, nil ctx, IgnoreDirs, and cancellation.
	if _, err := ScanDir(nil, "/nonexistent/dotenv-vet/dir", Options{}); err == nil {
		t.Error("expected error for nonexistent dir")
	}
	tmpFile := filepath.Join(t.TempDir(), "f.txt")
	if err := os.WriteFile(tmpFile, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ScanDir(context.Background(), tmpFile, Options{}); err == nil {
		t.Error("expected error when ScanDir root is a file")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ScanDir(ctx, t.TempDir(), Options{IgnoreDirs: []string{"custom"}}); err == nil {
		t.Error("expected context cancellation error from ScanDir")
	}

	// scanUnifiedDiff edge cases (empty, deleted file, context lines).
	if got := scanUnifiedDiff(nil, Options{}); got != nil {
		t.Errorf("scanUnifiedDiff(nil, Options{}) = %v, want nil", got)
	}
	diffText := strings.Join([]string{
		"+++ /dev/null",
		"@@ -1,1 +0,0 @@",
		"-OLD=1",
		"+++ b/new.env",
		"@@ -1,2 +1,3 @@",
		" PORT=8080",
		"+AWS_KEY=AKIA" + "IOSFODNN7EXAMPLE",
		" DEBUG=false",
	}, "\n")
	diffFindings := scanUnifiedDiff([]byte(diffText), Options{})
	if len(diffFindings) != 1 || diffFindings[0].Location.File != "new.env" || diffFindings[0].Location.Line != 2 {
		t.Fatalf("unexpected diffFindings: %+v", diffFindings)
	}
	assertNoRawSecret(t, diffFindings[0], "AKIAIOSFODNN7EXAMPLE")

	// Direct sortFindings check across all tie-breakers.
	toSort := []model.Finding{
		{Severity: model.SeverityWarning, Location: model.Location{File: "b.env", Line: 1}, RuleID: "r2", Key: "B"},
		{Severity: model.SeverityError, Location: model.Location{File: "b.env", Line: 2}, RuleID: "r1", Key: "A"},
		{Severity: model.SeverityError, Location: model.Location{File: "a.env", Line: 2}, RuleID: "r2", Key: "B"},
		{Severity: model.SeverityError, Location: model.Location{File: "a.env", Line: 2}, RuleID: "r1", Key: "B"},
		{Severity: model.SeverityError, Location: model.Location{File: "a.env", Line: 2}, RuleID: "r1", Key: "A"},
		{Severity: model.SeverityError, Location: model.Location{File: "a.env", Line: 1}, RuleID: "r1", Key: "A"},
	}
	sortFindings(toSort)
	if toSort[0].Location.File != "a.env" || toSort[0].Location.Line != 1 ||
		toSort[1].Key != "A" || toSort[2].Key != "B" ||
		toSort[3].RuleID != "r2" || toSort[5].Severity != model.SeverityWarning {
		t.Errorf("sortFindings order unexpected: %+v", toSort)
	}
}

func assertNoRawSecret(t *testing.T, f model.Finding, rawSecret string) {
	t.Helper()
	if rawSecret == "" {
		return
	}
	if strings.Contains(f.Message, rawSecret) {
		t.Errorf("SECURITY VIOLATION: raw secret leaked in Finding.Message: %q", f.Message)
	}
	if strings.Contains(f.Hint, rawSecret) {
		t.Errorf("SECURITY VIOLATION: raw secret leaked in Finding.Hint: %q", f.Hint)
	}
	if strings.Contains(f.RedactedSnippet, rawSecret) {
		t.Errorf("SECURITY VIOLATION: raw secret leaked in Finding.RedactedSnippet: %q", f.RedactedSnippet)
	}
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatalf("json.Marshal(Finding): %v", err)
	}
	if strings.Contains(string(data), rawSecret) {
		t.Errorf("SECURITY VIOLATION: raw secret leaked in JSON output: %s", string(data))
	}
}

func TestCustomPatternsDetectAndRedact(t *testing.T) {
	pats, err := CompileCustomPatterns([]string{`\bacme_[A-Za-z0-9]{12}\b`})
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("INTERNAL_TOKEN=acme_AbCdEf123456\nSUPPRESSED=acme_ZyXwVu654321 # dotenv-vet:ignore-secret\nOTHER=plain\n")
	for _, f := range ScanContent("app.conf", content, Options{}) {
		if f.RuleID == RuleCustomPattern {
			t.Fatalf("custom finding without custom patterns: %+v", f)
		}
	}
	var got []model.Finding
	for _, f := range ScanContent("app.conf", content, Options{CustomPatterns: pats}) {
		if f.RuleID == RuleCustomPattern {
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		t.Fatalf("got %d custom findings, want 1 (suppressed line must be ignored): %+v", len(got), got)
	}
	if got[0].RuleID != RuleCustomPattern {
		t.Errorf("rule = %q, want %q", got[0].RuleID, RuleCustomPattern)
	}

	diffText := strings.Join([]string{
		"+++ b/app.conf",
		"@@ -1,0 +1,2 @@",
		"+INTERNAL_TOKEN=acme_AbCdEf123456",
		"+SUPPRESSED=acme_ZyXwVu654321 # dotenv-vet:ignore-secret",
	}, "\n")
	var diffCustom []model.Finding
	for _, f := range scanUnifiedDiff([]byte(diffText), Options{CustomPatterns: pats}) {
		if f.RuleID == RuleCustomPattern {
			diffCustom = append(diffCustom, f)
		}
	}
	if len(diffCustom) != 1 {
		t.Fatalf("got %d custom diff findings, want 1: %+v", len(diffCustom), diffCustom)
	}
	if strings.Contains(got[0].RedactedSnippet, "acme_AbCdEf123456") {
		t.Errorf("custom match was not redacted: %q", got[0].RedactedSnippet)
	}
	if !strings.Contains(got[0].RedactedSnippet, model.RedactValue("acme_AbCdEf123456")) {
		t.Errorf("snippet %q does not use model.RedactValue", got[0].RedactedSnippet)
	}
}

func TestCompileCustomPatternsRejectsInvalidRegex(t *testing.T) {
	if _, err := CompileCustomPatterns([]string{"acme_("}); err == nil {
		t.Fatal("expected error for invalid regex")
	}
	if _, err := CompileCustomPatterns([]string{"  "}); err == nil {
		t.Fatal("expected error for empty pattern")
	}
}

func TestAllowlistKeysAndPaths(t *testing.T) {
	content := []byte("PUBLIC_BUILD_ID=AKIAIOSFODNN7EXAMPLE\nAWS_KEY=AKIAIOSFODNN7EXAMPLE\n")
	all := ScanContent("config/app.env", content, Options{})
	if len(all) != 2 {
		t.Fatalf("baseline findings = %d, want 2", len(all))
	}
	kept := ScanContent("config/app.env", content, Options{AllowlistKeys: []string{"PUBLIC_*"}})
	if len(kept) != 1 || kept[0].Key != "AWS_KEY" {
		t.Fatalf("allowlisted key findings = %+v, want only AWS_KEY", kept)
	}
	for _, p := range []string{"config/app.env", "config/*.env", "config/**"} {
		if got := ScanContent("config/app.env", content, Options{AllowlistPaths: []string{p}}); len(got) != 0 {
			t.Errorf("path %q: got %d findings, want 0", p, len(got))
		}
	}
	if got := ScanContent("other/app.env", content, Options{AllowlistPaths: []string{"config/**"}}); len(got) != 2 {
		t.Errorf("unrelated path: got %d findings, want 2", len(got))
	}
}
