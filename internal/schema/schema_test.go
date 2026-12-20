package schema

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azidovex/dotenv-vet/internal/dotenv"
	"github.com/azidovex/dotenv-vet/internal/model"
)

func TestParseSchemaAllTypesAndModifiers(t *testing.T) {
	src := "\xEF\xBB\xBF" + strings.Join([]string{
		"# PostgreSQL connection",
		"DATABASE_URL=url required secret # inline note",
		"PORT=port default(8080) min=1024 max=65535",
		"LOG_LEVEL=enum(debug, info, warn, error) default(info)",
		"MAX_RETRIES=int min=0 max=10 default(3)",
		"RATE_LIMIT=float min=0.1 max=1000.0",
		"ENABLE_METRICS=bool default(false)",
		"SUPPORT_EMAIL=email required",
		"API_KEY=regex(^sk_([a-zA-Z0-9]{4,})_#tag$) required secret",
		"APP_NAME=string min=1 max=64 required",
		"",
		"# Detached comment",
		"",
		"OPTIONAL_STR=string default()",
	}, "\r\n")

	s, err := Parse(strings.NewReader(src), ".env.schema")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(s.Errors) != 0 {
		t.Fatalf("unexpected schema parse errors: %+v", s.Errors)
	}
	if len(s.Order) != 10 {
		t.Fatalf("expected 10 rules, got %d", len(s.Order))
	}

	db := s.Rules["DATABASE_URL"]
	if db.Type != model.TypeURL || !db.Required || !db.Secret || db.Description != "PostgreSQL connection\ninline note" {
		t.Errorf("unexpected DATABASE_URL rule: %+v", db)
	}

	port := s.Rules["PORT"]
	if port.Type != model.TypePort || !port.HasDefault || port.Default != "8080" || port.Min == nil || *port.Min != 1024 || port.Max == nil || *port.Max != 65535 {
		t.Errorf("unexpected PORT rule: %+v", port)
	}

	lvl := s.Rules["LOG_LEVEL"]
	if lvl.Type != model.TypeEnum || len(lvl.EnumValues) != 4 || lvl.EnumValues[1] != "info" {
		t.Errorf("unexpected LOG_LEVEL rule: %+v", lvl)
	}

	api := s.Rules["API_KEY"]
	if api.Type != model.TypeRegex || api.Pattern != `^sk_([a-zA-Z0-9]{4,})_#tag$` || !api.Secret {
		t.Errorf("unexpected API_KEY rule: %+v", api)
	}

	opt := s.Rules["OPTIONAL_STR"]
	if !opt.HasDefault || opt.Default != "" || opt.Description != "" {
		t.Errorf("unexpected OPTIONAL_STR rule: %+v", opt)
	}
}

func TestParseSchemaErrors(t *testing.T) {
	src := strings.Join([]string{
		"NO_EQUALS",
		"=string",
		"123BAD=string",
		"EMPTY_RHS=",
		"UNKNOWN_TYPE=boolean",
		"EMPTY_ENUM=enum()",
		"EMPTY_REGEX=regex()",
		"BAD_REGEX=regex([unclosed)",
		"UNTERM_PAREN=enum(a,b",
		"EXTRA_PAREN=string)",
		"BAD_MIN=int min=abc",
		"BAD_MAX=int max=NaN",
		"INV_RANGE=int min=10 max=5",
		"BAD_MOD=string bogusmod",
		"DUP=string",
		"DUP=int",
	}, "\n")

	s, err := ParseBytes([]byte(src), "bad.schema")
	if err != nil {
		t.Fatalf("ParseBytes error: %v", err)
	}
	if len(s.Errors) < 15 {
		t.Fatalf("expected at least 15 schema errors, got %d: %+v", len(s.Errors), s.Errors)
	}
	if len(s.Order) != 1 || s.Order[0] != "DUP" {
		t.Errorf("expected only DUP in valid rules, got %v", s.Order)
	}
}

func TestValidateCleanAndBrokenFixtures(t *testing.T) {
	cleanEnv, err := dotenv.ParseFile("../../examples/clean-app/.env")
	if err != nil {
		t.Fatalf("parse clean .env: %v", err)
	}
	cleanSchema, err := ParseFile("../../examples/clean-app/.env.schema")
	if err != nil {
		t.Fatalf("parse clean .env.schema: %v", err)
	}
	if len(cleanSchema.Errors) != 0 {
		t.Fatalf("clean schema errors: %+v", cleanSchema.Errors)
	}
	findings := Validate(cleanEnv, cleanSchema, ValidateOptions{Strict: true})
	if len(findings) != 0 {
		t.Errorf("expected 0 findings for clean-app, got %d: %+v", len(findings), findings)
	}

	brokenEnv, err := dotenv.ParseFile("../../examples/broken-app/.env")
	if err != nil {
		t.Fatalf("parse broken .env: %v", err)
	}
	brokenSchema, err := ParseFile("../../examples/broken-app/.env.schema")
	if err != nil {
		t.Fatalf("parse broken .env.schema: %v", err)
	}
	brokenFindings := Validate(brokenEnv, brokenSchema, ValidateOptions{Strict: true})
	if len(brokenFindings) < 6 {
		t.Fatalf("expected at least 6 findings for broken-app, got %d: %+v", len(brokenFindings), brokenFindings)
	}
}

func TestValidateAllTypesRangesStrictDuplicates(t *testing.T) {
	schemaSrc := strings.Join([]string{
		"REQ_NO_DEF=string required",
		"REQ_EMPTY=string required",
		"REQ_WITH_DEF=string required default(fallback)",
		"STR_LEN=string min=3 max=5",
		"INT_OK=int min=1 max=10",
		"INT_BAD=int",
		"INT_LOW=int min=5",
		"INT_HIGH=int max=5",
		"FLOAT_OK=float min=0.5 max=9.5",
		"FLOAT_BAD=float",
		"FLOAT_NAN=float",
		"BOOL_OK=bool",
		"BOOL_BAD=bool",
		"PORT_OK=port min=1024 max=65535",
		"PORT_BAD=port",
		"PORT_LOW=port min=1024",
		"URL_OK=url",
		"URL_BAD=url",
		"EMAIL_OK=email",
		"EMAIL_BAD=email",
		"EMAIL_NAME=email",
		"ENUM_OK=enum(a,b,c)",
		"ENUM_BAD=enum(a,b,c)",
		"REGEX_OK=regex(^foo_[0-9]+$)",
		"REGEX_BAD=regex(^foo_[0-9]+$)",
		"OPT_EMPTY=int",
	}, "\n")

	envSrc := strings.Join([]string{
		"REQ_EMPTY=",
		"STR_LEN=ab",
		"INT_OK=5",
		"INT_BAD=xyz",
		"INT_LOW=2",
		"INT_HIGH=99",
		"FLOAT_OK=3.14",
		"FLOAT_BAD=notfloat",
		"FLOAT_NAN=NaN",
		"BOOL_OK=YES",
		"BOOL_BAD=maybe",
		"PORT_OK=8080",
		"PORT_BAD=70000",
		"PORT_LOW=80",
		"URL_OK=https://example.com/path",
		"URL_BAD=not a url",
		"EMAIL_OK=dev@example.com",
		"EMAIL_BAD=dev@localhost",
		"EMAIL_NAME=Dev <dev@example.com>",
		"ENUM_OK=b",
		"ENUM_BAD=z",
		"REGEX_OK=foo_123",
		"REGEX_BAD=bar_123",
		"OPT_EMPTY=",
		"EXTRA_KEY=hello",
		"INT_OK=6",
	}, "\n")

	s, err := ParseBytes([]byte(schemaSrc), "test.schema")
	if err != nil || len(s.Errors) != 0 {
		t.Fatalf("schema parse failed: err=%v errs=%+v", err, s.Errors)
	}
	env, err := dotenv.ParseBytes([]byte(envSrc), "test.env")
	if err != nil {
		t.Fatalf("env parse failed: %v", err)
	}

	findings := Validate(env, s, ValidateOptions{Strict: true})

	byKey := make(map[string]model.Finding)
	for _, f := range findings {
		byKey[f.Key] = f
	}

	expectedRules := map[string]string{
		"REQ_NO_DEF":   RuleMissingRequired,
		"REQ_EMPTY":    RuleMissingRequired,
		"REQ_WITH_DEF": RuleMissingRequired,
		"STR_LEN":      RuleOutOfRange,
		"INT_BAD":      RuleInvalidType,
		"INT_LOW":      RuleOutOfRange,
		"INT_HIGH":     RuleOutOfRange,
		"FLOAT_BAD":    RuleInvalidType,
		"FLOAT_NAN":    RuleInvalidType,
		"BOOL_BAD":     RuleInvalidType,
		"PORT_BAD":     RuleInvalidType,
		"PORT_LOW":     RuleOutOfRange,
		"URL_BAD":      RuleInvalidType,
		"EMAIL_BAD":    RuleInvalidType,
		"EMAIL_NAME":   RuleInvalidType,
		"ENUM_BAD":     RuleInvalidEnum,
		"REGEX_BAD":    RuleRegexMismatch,
		"EXTRA_KEY":    RuleUnknownKey,
		"INT_OK":       RuleDuplicateKey,
	}

	for key, wantRule := range expectedRules {
		f, ok := byKey[key]
		if !ok {
			t.Errorf("expected finding for key %s (rule %s), got none", key, wantRule)
			continue
		}
		if f.RuleID != wantRule {
			t.Errorf("key %s: got rule %s, want %s (msg: %s)", key, f.RuleID, wantRule, f.Message)
		}
	}

	if byKey["REQ_WITH_DEF"].Severity != model.SeverityInfo {
		t.Errorf("REQ_WITH_DEF should be SeverityInfo, got %s", byKey["REQ_WITH_DEF"].Severity)
	}

	// Verify AllowDuplicates suppresses duplicate warning.
	findingsNoDup := Validate(env, s, ValidateOptions{Strict: false, AllowDuplicates: true})
	for _, f := range findingsNoDup {
		if f.RuleID == RuleDuplicateKey || f.RuleID == RuleUnknownKey {
			t.Errorf("unexpected finding with Strict=false, AllowDuplicates=true: %+v", f)
		}
	}
}

func TestValidateSecretRedactionInvariant(t *testing.T) {
	rawSecret := "super_secret_token_9876543210_do_not_leak"
	s, _ := ParseBytes([]byte("API_TOKEN=regex(^prod_[0-9]+$) required secret\n"), ".env.schema")
	env, _ := dotenv.ParseBytes([]byte("API_TOKEN="+rawSecret+"\nUNKNOWN_SECRET="+rawSecret+"\n"), ".env")

	findings := Validate(env, s, ValidateOptions{Strict: true})
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d: %+v", len(findings), findings)
	}

	for _, f := range findings {
		if strings.Contains(f.Message, rawSecret) || strings.Contains(f.Hint, rawSecret) || strings.Contains(f.RedactedSnippet, rawSecret) {
			t.Fatalf("SECURITY VIOLATION: raw secret leaked in finding: %+v", f)
		}
		if !strings.Contains(f.RedactedSnippet, "***") {
			t.Errorf("expected redacted snippet with ***, got %q", f.RedactedSnippet)
		}
	}
}

func TestValidateEdgeCases(t *testing.T) {
	if Validate(nil, &model.Schema{}, ValidateOptions{}) != nil {
		t.Error("Validate(nil, ...) should return nil")
	}
	if Validate(&model.EnvFile{}, nil, ValidateOptions{}) != nil {
		t.Error("Validate(..., nil) should return nil")
	}

	// Manually constructed schema with no Order, invalid UTF-8 string, bad regex, and unknown FieldType.
	s := &model.Schema{
		Path: "manual.schema",
		Rules: map[string]model.FieldRule{
			"BAD_UTF8": {Key: "BAD_UTF8", Type: model.TypeString},
			"BAD_RE":   {Key: "BAD_RE", Type: model.TypeRegex, Pattern: "[unclosed"},
			"BAD_TYPE": {Key: "BAD_TYPE", Type: model.FieldType("custom")},
		},
	}
	env := &model.EnvFile{
		Path: "manual.env",
		ByKey: map[string]model.EnvEntry{
			"BAD_UTF8": {Key: "BAD_UTF8", Value: string([]byte{0xff, 0xfe}), Line: 1},
			"BAD_RE":   {Key: "BAD_RE", Value: "abc", Line: 2},
			"BAD_TYPE": {Key: "BAD_TYPE", Value: "abc", Line: 3},
		},
	}
	findings := Validate(env, s, ValidateOptions{})
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(findings), findings)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) {
	return 0, errors.New("read error")
}

func TestParseFileAndReaderErrors(t *testing.T) {
	if _, err := Parse(errReader{}, "err.schema"); err == nil {
		t.Error("expected reader error")
	}
	if _, err := ParseFile(filepath.Join(t.TempDir(), "missing.schema")); err == nil {
		t.Error("expected missing file error")
	}

	// Also verify ParseFile works on a temp file.
	p := filepath.Join(t.TempDir(), ".env.schema")
	if err := os.WriteFile(p, []byte("PORT=port\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := ParseFile(p)
	if err != nil || len(s.Rules) != 1 {
		t.Fatalf("ParseFile failed: err=%v rules=%+v", err, s.Rules)
	}
}

func TestParseSchemaOversizedFileAndReader(t *testing.T) {
	dir := t.TempDir()
	bigPath := filepath.Join(dir, "huge.schema")
	f, err := os.Create(bigPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxFileSize + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	if _, err := ParseFile(bigPath); err == nil || !strings.Contains(err.Error(), "exceeds maximum allowed size") {
		t.Errorf("expected oversized schema file error, got %v", err)
	}

	oversized := bytes.NewReader(make([]byte, MaxFileSize+1))
	if _, err := Parse(oversized, "stream.schema"); err == nil || !strings.Contains(err.Error(), "exceeds maximum allowed size") {
		t.Errorf("expected oversized schema reader error, got %v", err)
	}
}

func FuzzParseSchema(f *testing.F) {
	seeds := [][]byte{
		[]byte("PORT=port default(8080) min=1024 max=65535\n"),
		[]byte("# desc\nAPI_KEY=regex(^sk_[a-z]+$) required secret # inline\n"),
		[]byte("LOG=enum(debug,info,warn) default(info)\n"),
		[]byte("BAD\n=int\nX=regex(([)\nY=int min=10 max=1\n"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := ParseBytes(data, "fuzz.schema")
		if err != nil {
			t.Fatalf("ParseBytes returned unexpected error: %v", err)
		}
		if s == nil {
			t.Fatal("ParseBytes returned nil Schema")
		}
		env, _ := dotenv.ParseBytes([]byte("PORT=8080\nAPI_KEY=sk_test\n"), "fuzz.env")
		_ = Validate(env, s, ValidateOptions{Strict: true})
	})
}
