package report

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"strings"
	"testing"

	"github.com/azidovex/dotenv-vet/internal/model"
)

func sampleReport() model.Report {
	r := model.Report{
		Command: "check",
		Target:  ".env",
		Findings: []model.Finding{
			{
				RuleID:          "secret/aws-access-key",
				Severity:        model.SeverityError,
				Category:        model.CategorySecret,
				Message:         "Potential AWS Access Key ID detected in AWS_ACCESS_KEY_ID",
				Key:             "AWS_ACCESS_KEY_ID",
				Location:        model.Location{File: "./.env", Line: 4, Column: 19},
				Hint:            "Rotate this credential and move it to a secret manager",
				RedactedSnippet: model.RedactValue("AKIAIOSFODNN7EXAMPLE"),
			},
			{
				RuleID:          "secret/aws-access-key",
				Severity:        model.SeverityError,
				Category:        model.CategorySecret,
				Message:         "Potential AWS Access Key ID detected in BACKUP_AWS_KEY",
				Key:             "BACKUP_AWS_KEY",
				Location:        model.Location{File: ".env", Line: 9},
				RedactedSnippet: model.RedactValue("AKIAI44QH8DHBEXAMPLE"),
			},
			{
				RuleID:   "schema/invalid-port",
				Severity: model.SeverityWarning,
				Category: model.CategorySchema,
				Message:  "PORT value 80 is below minimum 1024",
				Key:      "PORT",
				Location: model.Location{File: ".env", Line: 12},
				Hint:     "Use an unprivileged port >= 1024",
			},
			{
				RuleID:   "unused/var",
				Severity: model.SeverityInfo,
				Category: model.CategoryUnused,
				Message:  "LEGACY_FLAG is declared in .env but never referenced in code",
				Key:      "LEGACY_FLAG",
				Location: model.Location{File: ".env", Line: 20},
			},
		},
	}
	r.Finalize(42)
	return r
}

func TestParseFormat(t *testing.T) {
	tests := []struct {
		in      string
		want    Format
		wantErr bool
	}{
		{"", FormatTable, false},
		{"table", FormatTable, false},
		{"TABLE", FormatTable, false},
		{"json", FormatJSON, false},
		{"sarif", FormatSARIF, false},
		{"junit", FormatJUnit, false},
		{"  SARIF  ", FormatSARIF, false},
		{"yaml", "", true},
	}
	for _, tc := range tests {
		got, err := ParseFormat(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseFormat(%q) err = %v, wantErr %v", tc.in, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseFormat(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRenderTable_NoColorAndTTY(t *testing.T) {
	t.Setenv("NO_COLOR", "")

	rep := sampleReport()

	// Non-TTY buffer should have no ANSI escape sequences by default.
	var buf bytes.Buffer
	if err := Render(&buf, rep, Options{Format: FormatTable}); err != nil {
		t.Fatalf("Render table failed: %v", err)
	}
	out := buf.String()
	if strings.Contains(out, "\x1b[") {
		t.Errorf("expected no ANSI codes for non-TTY buffer, got:\n%s", out)
	}
	for _, want := range []string{
		"FAIL",
		"dotenv-vet check (.env)",
		"ERROR",
		"WARN",
		"INFO",
		"secret/aws-access-key",
		"schema/invalid-port",
		"unused/var",
		"hint: Rotate this credential",
		"2 error(s)",
		"1 warning(s)",
		"1 info",
		"(42ms)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("table output missing %q:\n%s", want, out)
		}
	}

	// ForceColor emits ANSI codes when NO_COLOR is unset.
	buf.Reset()
	if err := Render(&buf, rep, Options{Format: FormatTable, ForceColor: true}); err != nil {
		t.Fatalf("Render table with ForceColor failed: %v", err)
	}
	if !strings.Contains(buf.String(), "\x1b[") {
		t.Errorf("expected ANSI color codes with ForceColor=true")
	}

	// NoColor overrides ForceColor.
	buf.Reset()
	if err := Render(&buf, rep, Options{Format: FormatTable, ForceColor: true, NoColor: true}); err != nil {
		t.Fatalf("Render table with NoColor failed: %v", err)
	}
	if strings.Contains(buf.String(), "\x1b[") {
		t.Errorf("expected no ANSI color codes when NoColor=true")
	}

	// NO_COLOR env var overrides ForceColor.
	t.Setenv("NO_COLOR", "1")
	buf.Reset()
	if err := Render(&buf, rep, Options{Format: FormatTable, ForceColor: true}); err != nil {
		t.Fatalf("Render table with NO_COLOR=1 failed: %v", err)
	}
	if strings.Contains(buf.String(), "\x1b[") {
		t.Errorf("expected no ANSI color codes when NO_COLOR=1")
	}
}

func TestRenderTable_PassAndStrict(t *testing.T) {
	t.Setenv("NO_COLOR", "1")

	clean := model.Report{Command: "check", Target: ".env"}
	clean.Finalize(5)

	var buf bytes.Buffer
	if err := Render(&buf, clean, Options{Format: FormatTable}); err != nil {
		t.Fatalf("Render clean table failed: %v", err)
	}
	if !strings.Contains(buf.String(), "PASS") {
		t.Errorf("expected PASS badge for clean report, got:\n%s", buf.String())
	}

	warnOnly := model.Report{
		Command: "check",
		Target:  ".env",
		Findings: []model.Finding{
			{
				RuleID:   "schema/warn",
				Severity: model.SeverityWarning,
				Category: model.CategorySchema,
				Message:  "minor warning",
				Location: model.Location{File: ".env", Line: 1},
			},
		},
	}
	warnOnly.Finalize(7)

	buf.Reset()
	if err := Render(&buf, warnOnly, Options{Format: FormatTable, Strict: false}); err != nil {
		t.Fatalf("Render warnOnly non-strict failed: %v", err)
	}
	if !strings.Contains(buf.String(), "PASS") {
		t.Errorf("expected PASS badge for warning-only report without strict, got:\n%s", buf.String())
	}

	buf.Reset()
	if err := Render(&buf, warnOnly, Options{Format: FormatTable, Strict: true}); err != nil {
		t.Fatalf("Render warnOnly strict failed: %v", err)
	}
	if !strings.Contains(buf.String(), "FAIL") {
		t.Errorf("expected FAIL badge for warning-only report with strict=true, got:\n%s", buf.String())
	}
}

func TestRenderJSON(t *testing.T) {
	rep := sampleReport()
	var buf bytes.Buffer
	if err := Render(&buf, rep, Options{Format: FormatJSON}); err != nil {
		t.Fatalf("Render JSON failed: %v", err)
	}

	var decoded model.Report
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, buf.String())
	}
	if decoded.Command != rep.Command || decoded.Target != rep.Target {
		t.Errorf("decoded header = (%q, %q), want (%q, %q)", decoded.Command, decoded.Target, rep.Command, rep.Target)
	}
	if len(decoded.Findings) != len(rep.Findings) {
		t.Fatalf("decoded findings len = %d, want %d", len(decoded.Findings), len(rep.Findings))
	}
	if decoded.Summary != rep.Summary {
		t.Errorf("decoded summary = %+v, want %+v", decoded.Summary, rep.Summary)
	}

	// Empty findings should serialize as [] rather than null.
	empty := model.Report{Command: "secrets", Target: "."}
	empty.Finalize(1)
	buf.Reset()
	if err := Render(&buf, empty, Options{Format: FormatJSON}); err != nil {
		t.Fatalf("Render empty JSON failed: %v", err)
	}
	if !strings.Contains(buf.String(), `"findings": []`) {
		t.Errorf("expected empty findings array [], got:\n%s", buf.String())
	}

	// Regression test (LPH-001): --strict with warning-only findings must emit passed=false.
	warnOnly := model.Report{
		Command: "check",
		Target:  ".env",
		Findings: []model.Finding{
			{
				RuleID:   "ENV002",
				Severity: model.SeverityWarning,
				Category: model.CategoryParse,
				Message:  "duplicate key PORT",
				Location: model.Location{File: ".env", Line: 2},
			},
		},
	}
	warnOnly.Finalize(2)

	buf.Reset()
	if err := Render(&buf, warnOnly, Options{Format: FormatJSON, Strict: false}); err != nil {
		t.Fatalf("Render warnOnly JSON non-strict failed: %v", err)
	}
	var nonStrictDecoded model.Report
	if err := json.Unmarshal(buf.Bytes(), &nonStrictDecoded); err != nil {
		t.Fatalf("unmarshal non-strict JSON failed: %v", err)
	}
	if !nonStrictDecoded.Summary.Passed {
		t.Errorf("expected summary.passed=true in non-strict mode")
	}

	buf.Reset()
	if err := Render(&buf, warnOnly, Options{Format: FormatJSON, Strict: true}); err != nil {
		t.Fatalf("Render warnOnly JSON strict failed: %v", err)
	}
	var strictDecoded model.Report
	if err := json.Unmarshal(buf.Bytes(), &strictDecoded); err != nil {
		t.Fatalf("unmarshal strict JSON failed: %v", err)
	}
	if strictDecoded.Summary.Passed {
		t.Errorf("LPH-001 regression: expected summary.passed=false when Strict=true with warnings")
	}
}

func TestRenderSARIF(t *testing.T) {
	rep := sampleReport()
	var buf bytes.Buffer
	err := Render(&buf, rep, Options{
		Format:  FormatSARIF,
		Version: "1.2.3",
	})
	if err != nil {
		t.Fatalf("Render SARIF failed: %v", err)
	}

	var doc sarifLog
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v\n%s", err, buf.String())
	}

	if doc.Schema != "https://json.schemastore.org/sarif-2.1.0.json" {
		t.Errorf("$schema = %q, want SARIF 2.1.0 schema URL", doc.Schema)
	}
	if doc.Version != "2.1.0" {
		t.Errorf("version = %q, want 2.1.0", doc.Version)
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("len(runs) = %d, want 1", len(doc.Runs))
	}

	run := doc.Runs[0]
	if run.Tool.Driver.Name != "dotenv-vet" {
		t.Errorf("driver.name = %q, want dotenv-vet", run.Tool.Driver.Name)
	}
	if run.Tool.Driver.Version != "1.2.3" {
		t.Errorf("driver.version = %q, want 1.2.3", run.Tool.Driver.Version)
	}
	if run.Tool.Driver.InformationURI != DefaultToolURI {
		t.Errorf("driver.informationUri = %q, want %q", run.Tool.Driver.InformationURI, DefaultToolURI)
	}

	// 4 findings with 3 unique rule IDs -> 3 deduplicated rules.
	if len(run.Tool.Driver.Rules) != 3 {
		t.Fatalf("len(rules) = %d, want 3 deduplicated rules", len(run.Tool.Driver.Rules))
	}
	if len(run.Results) != 4 {
		t.Fatalf("len(results) = %d, want 4", len(run.Results))
	}

	// Verify first result location normalization ("./.env" -> ".env"), region, and ruleIndex.
	r0 := run.Results[0]
	if r0.Level != "error" {
		t.Errorf("result[0].level = %q, want error", r0.Level)
	}
	if r0.RuleIndex < 0 || r0.RuleIndex >= len(run.Tool.Driver.Rules) ||
		run.Tool.Driver.Rules[r0.RuleIndex].ID != r0.RuleID {
		t.Errorf("result[0].ruleIndex %d does not match ruleId %q", r0.RuleIndex, r0.RuleID)
	}
	if len(r0.Locations) != 1 {
		t.Fatalf("result[0].locations len = %d, want 1", len(r0.Locations))
	}
	loc0 := r0.Locations[0].PhysicalLocation
	if loc0.ArtifactLocation.URI != ".env" {
		t.Errorf("artifactLocation.uri = %q, want .env", loc0.ArtifactLocation.URI)
	}
	if loc0.Region == nil || loc0.Region.StartLine != 4 || loc0.Region.StartColumn != 19 {
		t.Errorf("region = %+v, want startLine=4 startColumn=19", loc0.Region)
	}

	// Verify warning and info levels map to "warning" and "note".
	if run.Results[2].Level != "warning" {
		t.Errorf("result[2].level = %q, want warning", run.Results[2].Level)
	}
	if run.Results[3].Level != "note" {
		t.Errorf("result[3].level = %q, want note", run.Results[3].Level)
	}

	// Empty report should produce valid SARIF with empty arrays (not null).
	empty := model.Report{Command: "check", Target: ".env"}
	empty.Finalize(0)
	buf.Reset()
	if err := Render(&buf, empty, Options{Format: FormatSARIF}); err != nil {
		t.Fatalf("Render empty SARIF failed: %v", err)
	}
	if !strings.Contains(buf.String(), `"rules": []`) || !strings.Contains(buf.String(), `"results": []`) {
		t.Errorf("expected empty rules/results arrays in SARIF, got:\n%s", buf.String())
	}
}

func TestRenderJUnit(t *testing.T) {
	rep := sampleReport()
	// Include a control character to verify XML 1.0 sanitization.
	rep.Findings[0].Message += " \x00clean"

	var buf bytes.Buffer
	if err := Render(&buf, rep, Options{Format: FormatJUnit}); err != nil {
		t.Fatalf("Render JUnit failed: %v", err)
	}

	out := buf.String()
	if !strings.HasPrefix(out, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>") {
		t.Errorf("JUnit output missing XML header:\n%s", out)
	}

	var parsed junitTestSuites
	if err := xml.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JUnit XML: %v\n%s", err, out)
	}

	if parsed.Tests != 4 {
		t.Errorf("testsuites.tests = %d, want 4", parsed.Tests)
	}
	// Non-strict (LPH-006): 2 errors = 2 failures; 1 warning + 1 info = system-out.
	if parsed.Failures != 2 {
		t.Errorf("testsuites.failures (non-strict) = %d, want 2", parsed.Failures)
	}
	if len(parsed.Suites) != 1 || len(parsed.Suites[0].TestCases) != 4 {
		t.Fatalf("unexpected suite/testcase counts: %+v", parsed)
	}
	if parsed.Suites[0].TestCases[0].Failure == nil {
		t.Errorf("expected failure on error testcase")
	}
	if parsed.Suites[0].TestCases[2].Failure != nil || parsed.Suites[0].TestCases[2].SystemOut == "" {
		t.Errorf("LPH-006 regression: expected system-out (no failure) on warning testcase when Strict=false")
	}
	if parsed.Suites[0].TestCases[3].Failure != nil || parsed.Suites[0].TestCases[3].SystemOut == "" {
		t.Errorf("expected system-out (no failure) on info testcase")
	}

	// Strict mode (LPH-006): 2 errors + 1 warning = 3 failures.
	buf.Reset()
	if err := Render(&buf, rep, Options{Format: FormatJUnit, Strict: true}); err != nil {
		t.Fatalf("Render strict JUnit failed: %v", err)
	}
	var strictParsed junitTestSuites
	if err := xml.Unmarshal(buf.Bytes(), &strictParsed); err != nil {
		t.Fatalf("invalid strict JUnit XML: %v", err)
	}
	if strictParsed.Failures != 3 {
		t.Errorf("testsuites.failures (strict) = %d, want 3", strictParsed.Failures)
	}
	if strictParsed.Suites[0].TestCases[2].Failure == nil {
		t.Errorf("expected failure on warning testcase when Strict=true")
	}

	// Clean report emits 1 passing testcase.
	clean := model.Report{Command: "check", Target: ".env"}
	clean.Finalize(10)
	buf.Reset()
	if err := Render(&buf, clean, Options{Format: FormatJUnit}); err != nil {
		t.Fatalf("Render clean JUnit failed: %v", err)
	}
	var cleanParsed junitTestSuites
	if err := xml.Unmarshal(buf.Bytes(), &cleanParsed); err != nil {
		t.Fatalf("invalid clean JUnit XML: %v", err)
	}
	if cleanParsed.Tests != 1 || cleanParsed.Failures != 0 {
		t.Errorf("clean JUnit tests=%d failures=%d, want 1 and 0", cleanParsed.Tests, cleanParsed.Failures)
	}
}

func TestSecurityInvariant_NoRawSecretsInAnyFormat(t *testing.T) {
	rawSecrets := []string{
		"AKIAIOSFODNN7EXAMPLE",
		"ghp_1234567890abcdefghijklmnopqrstuvwxyz",
		"sk_" + "live_51AbCdEfGhIjKlMnOpQrStUvWxYz123456",
		"postgres://admin:SuperSecretPass99!@db.internal:5432/prod",
	}

	findings := make([]model.Finding, 0, len(rawSecrets))
	for i, s := range rawSecrets {
		findings = append(findings, model.Finding{
			RuleID:          "secret/detected",
			Severity:        model.SeverityError,
			Category:        model.CategorySecret,
			Message:         "Secret detected in environment variable",
			Key:             "SECRET_KEY",
			Location:        model.Location{File: ".env", Line: i + 1},
			RedactedSnippet: model.RedactValue(s),
		})
	}
	rep := model.Report{
		Command:  "secrets",
		Target:   ".env",
		Findings: findings,
	}
	rep.Finalize(15)

	formats := []Format{FormatTable, FormatJSON, FormatSARIF, FormatJUnit}
	for _, f := range formats {
		var buf bytes.Buffer
		if err := Render(&buf, rep, Options{Format: f, NoColor: true, Version: "0.1.0"}); err != nil {
			t.Fatalf("Render(%s) failed: %v", f, err)
		}
		rendered := buf.String()
		for _, secret := range rawSecrets {
			if strings.Contains(rendered, secret) {
				t.Errorf("SECURITY VIOLATION: raw secret %q leaked in %s output:\n%s", secret, f, rendered)
			}
		}
	}
}
