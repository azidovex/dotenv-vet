package model

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRedactValueInvariants(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"len1", "a", "***"},
		{"len4", "pass", "***"},
		{"len8", "12345678", "***"},
		{"len9", "123456789", "1***9"},
		{"len11", "12345678901", "1***1"},
		{"len12", "123456789012", "12***2"},
		{"len16", "1234567890123456", "12***56"},
		{"len20", "AKIAIOSFODNN7EXAMPLE", "AKI***LE"},
		{"long_secret", "sk_" + "live_51H1234567890abcdefghijklmnopqrstuvwxyz", "sk_***yz"},
		{"unicode", "αβγδεζηθικλμνξοπρστυφχψω", "αβγ***ψω"},
		{"multiline_control", "abc\ndefghijklmnopqrstuv\n", "abc***v?"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactValue(tc.in)
			if got != tc.want {
				t.Errorf("RedactValue(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if tc.in == "" {
				return
			}
			// Verify mask presence.
			if !strings.Contains(got, "***") {
				t.Errorf("RedactValue(%q) = %q, missing mask ***", tc.in, got)
			}
			// Verify exposed rune count <= 5 and <= 25% of input rune length.
			inRunes := utf8.RuneCountInString(tc.in)
			exposedRunes := utf8.RuneCountInString(got) - 3 // subtract "***"
			if exposedRunes > 5 {
				t.Errorf("RedactValue(%q) exposed %d runes (>5)", tc.in, exposedRunes)
			}
			if exposedRunes*4 > inRunes {
				t.Errorf("RedactValue(%q) exposed %d/%d runes (>25%%)", tc.in, exposedRunes, inRunes)
			}
			// Verify full secret is never leaked (except literal "***").
			if tc.in != "***" && got == tc.in {
				t.Errorf("RedactValue(%q) leaked full input", tc.in)
			}
			// Verify no raw newlines/tabs in output.
			if strings.ContainsAny(got, "\r\n\t") {
				t.Errorf("RedactValue(%q) = %q contains control whitespace", tc.in, got)
			}
		})
	}
}

func TestEnvEntryJSONOmitsValues(t *testing.T) {
	entry := EnvEntry{
		Key:      "API_KEY",
		Value:    "sk_live_super_secret_value_12345",
		RawValue: `"sk_live_super_secret_value_12345"`,
		Line:     4,
		Column:   1,
	}
	b, err := json.Marshal(entry)
	if err != nil {
		t.Fatalf("json.Marshal(EnvEntry) error: %v", err)
	}
	s := string(b)
	if strings.Contains(s, "super_secret") {
		t.Fatalf("EnvEntry JSON leaked secret value: %s", s)
	}
}

func TestEnvFileHelpers(t *testing.T) {
	ef := &EnvFile{
		Path: ".env",
		ByKey: map[string]EnvEntry{
			"Z_KEY": {Key: "Z_KEY", Value: "1"},
			"A_KEY": {Key: "A_KEY", Value: "2"},
		},
	}
	if got, ok := ef.Get("A_KEY"); !ok || got.Value != "2" {
		t.Fatalf("Get(A_KEY) = (%+v, %v), want value 2", got, ok)
	}
	if _, ok := ef.Get("MISSING"); ok {
		t.Fatalf("Get(MISSING) = true, want false")
	}
	keys := ef.Keys()
	if len(keys) != 2 || keys[0] != "A_KEY" || keys[1] != "Z_KEY" {
		t.Fatalf("Keys() = %v, want [A_KEY Z_KEY]", keys)
	}
	var nilFile *EnvFile
	if _, ok := nilFile.Get("A_KEY"); ok {
		t.Fatalf("nil EnvFile.Get should return false")
	}
	if nilFile.Keys() != nil {
		t.Fatalf("nil EnvFile.Keys should return nil")
	}
}

func TestFieldTypeIsValid(t *testing.T) {
	valid := []FieldType{TypeString, TypeInt, TypeFloat, TypeBool, TypeURL, TypeEmail, TypePort, TypeEnum, TypeRegex}
	for _, ft := range valid {
		if !ft.IsValid() {
			t.Errorf("FieldType(%q).IsValid() = false, want true", ft)
		}
	}
	if FieldType("unknown").IsValid() {
		t.Errorf("FieldType(unknown).IsValid() = true, want false")
	}
}

func TestLocationAndParseError(t *testing.T) {
	if got := (Location{File: ".env", Line: 10, Column: 3}).String(); got != ".env:10:3" {
		t.Errorf("Location.String() = %q, want .env:10:3", got)
	}
	if got := (Location{File: ".env", Line: 10}).String(); got != ".env:10" {
		t.Errorf("Location.String() = %q, want .env:10", got)
	}
	if got := (Location{File: ".env"}).String(); got != ".env" {
		t.Errorf("Location.String() = %q, want .env", got)
	}
	pe := ParseError{File: ".env", Line: 5, Column: 2, Message: "unterminated quote"}
	if got := pe.Error(); got != ".env:5:2: unterminated quote" {
		t.Errorf("ParseError.Error() = %q, want .env:5:2: unterminated quote", got)
	}
}

func TestReportFinalizeAndExitCode(t *testing.T) {
	r := Report{
		Command: "check",
		Target:  ".env",
		Findings: []Finding{
			{RuleID: "SCH001", Severity: SeverityWarning, Category: CategorySchema, Message: "warn"},
			{RuleID: "INF001", Severity: SeverityInfo, Category: CategoryUnused, Message: "info"},
		},
	}
	r.Finalize(12)
	if r.Summary.Total != 2 || r.Summary.Warnings != 1 || r.Summary.Info != 1 || !r.Summary.Passed {
		t.Fatalf("unexpected summary: %+v", r.Summary)
	}
	if r.ExitCode(false) != ExitOK {
		t.Errorf("ExitCode(strict=false) = %d, want %d", r.ExitCode(false), ExitOK)
	}
	if r.ExitCode(true) != ExitFindings {
		t.Errorf("ExitCode(strict=true) = %d, want %d", r.ExitCode(true), ExitFindings)
	}

	r.Findings = append(r.Findings, Finding{RuleID: "SEC001", Severity: SeverityError, Category: CategorySecret, Message: "leak"})
	r.Finalize(15)
	if r.Summary.Passed || r.Summary.Errors != 1 {
		t.Fatalf("unexpected summary after error: %+v", r.Summary)
	}
	if r.ExitCode(false) != ExitFindings {
		t.Errorf("ExitCode(strict=false) with error = %d, want %d", r.ExitCode(false), ExitFindings)
	}
}

func TestSeverityRank(t *testing.T) {
	if !(SeverityError.Rank() > SeverityWarning.Rank() && SeverityWarning.Rank() > SeverityInfo.Rank()) {
		t.Errorf("unexpected severity ranking: error=%d warn=%d info=%d",
			SeverityError.Rank(), SeverityWarning.Rank(), SeverityInfo.Rank())
	}
}
