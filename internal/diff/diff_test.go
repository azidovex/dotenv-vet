package diff

import (
	"strings"
	"testing"

	"github.com/azidovex/dotenv-vet/internal/dotenv"
	"github.com/azidovex/dotenv-vet/internal/model"
	"github.com/azidovex/dotenv-vet/internal/schema"
)

func TestDiffMissingExtraEmptyAndValueDiff(t *testing.T) {
	envA, err := dotenv.ParseBytes([]byte(strings.Join([]string{
		"ONLY_IN_A=alpha_secret_value_123456",
		"SAME=identical",
		"DIFF_VAL=prod_secret_999999999999",
		"REQ_EMPTY_A=",
		"REQ_EMPTY_B=present_in_a",
		"REQ_DEF_EMPTY=",
	}, "\n")), ".env")
	if err != nil {
		t.Fatal(err)
	}

	envB, err := dotenv.ParseBytes([]byte(strings.Join([]string{
		"ONLY_IN_B=beta_secret_value_654321",
		"SAME=identical",
		"DIFF_VAL=staging_secret_888888888",
		"REQ_EMPTY_A=present_in_b",
		"REQ_EMPTY_B=",
		"REQ_DEF_EMPTY=",
	}, "\n")), ".env.example")
	if err != nil {
		t.Fatal(err)
	}

	sch, err := schema.ParseBytes([]byte(strings.Join([]string{
		"ONLY_IN_A=string required secret",
		"ONLY_IN_B=string required secret",
		"DIFF_VAL=string required secret",
		"REQ_EMPTY_A=string required",
		"REQ_EMPTY_B=string required",
		"REQ_DEF_EMPTY=string required default(fallback)",
	}, "\n")), ".env.schema")
	if err != nil {
		t.Fatal(err)
	}

	items, findings := Diff(envA, envB, sch)
	if len(items) == 0 || len(findings) == 0 {
		t.Fatalf("expected non-empty diff items and findings, got items=%d findings=%d", len(items), len(findings))
	}

	kinds := make(map[string][]model.DiffKind)
	for _, it := range items {
		kinds[it.Key] = append(kinds[it.Key], it.Kind)
	}

	if len(kinds["SAME"]) != 0 {
		t.Errorf("SAME should have no diff items, got %v", kinds["SAME"])
	}
	if len(kinds["ONLY_IN_A"]) != 1 || kinds["ONLY_IN_A"][0] != model.DiffMissingInB {
		t.Errorf("ONLY_IN_A expected DiffMissingInB, got %v", kinds["ONLY_IN_A"])
	}
	if len(kinds["ONLY_IN_B"]) != 1 || kinds["ONLY_IN_B"][0] != model.DiffMissingInA {
		t.Errorf("ONLY_IN_B expected DiffMissingInA, got %v", kinds["ONLY_IN_B"])
	}
	if len(kinds["DIFF_VAL"]) != 1 || kinds["DIFF_VAL"][0] != model.DiffValueDiff {
		t.Errorf("DIFF_VAL expected DiffValueDiff, got %v", kinds["DIFF_VAL"])
	}
	if len(kinds["REQ_EMPTY_A"]) < 1 || kinds["REQ_EMPTY_A"][0] != model.DiffEmptyValue {
		t.Errorf("REQ_EMPTY_A expected DiffEmptyValue, got %v", kinds["REQ_EMPTY_A"])
	}
	if len(kinds["REQ_EMPTY_B"]) < 1 || kinds["REQ_EMPTY_B"][0] != model.DiffEmptyValue {
		t.Errorf("REQ_EMPTY_B expected DiffEmptyValue, got %v", kinds["REQ_EMPTY_B"])
	}
	if len(kinds["REQ_DEF_EMPTY"]) != 2 {
		t.Errorf("REQ_DEF_EMPTY expected 2 DiffEmptyValue items (A and B), got %v", kinds["REQ_DEF_EMPTY"])
	}

	// Verify strict redaction invariant across ALL items and findings.
	secrets := []string{
		"alpha_secret_value_123456",
		"beta_secret_value_654321",
		"prod_secret_999999999999",
		"staging_secret_888888888",
	}
	for _, sec := range secrets {
		for _, it := range items {
			if strings.Contains(it.RedactedA, sec) || strings.Contains(it.RedactedB, sec) || strings.Contains(it.Message, sec) {
				t.Fatalf("SECURITY VIOLATION: raw secret %q leaked in DiffItem: %+v", sec, it)
			}
		}
		for _, f := range findings {
			if strings.Contains(f.Message, sec) || strings.Contains(f.Hint, sec) || strings.Contains(f.RedactedSnippet, sec) {
				t.Fatalf("SECURITY VIOLATION: raw secret %q leaked in Finding: %+v", sec, f)
			}
		}
	}
}

func TestDiffWithoutSchemaAndNilFiles(t *testing.T) {
	envA, _ := dotenv.ParseBytes([]byte("A=1\nCOMMON=foo\n"), "a.env")
	envB, _ := dotenv.ParseBytes([]byte("B=2\nCOMMON=bar\n"), "b.env")

	items, findings := Diff(envA, envB, nil)
	if len(items) != 3 || len(findings) != 3 {
		t.Fatalf("expected 3 items and 3 findings, got items=%d findings=%d", len(items), len(findings))
	}
	for _, f := range findings {
		if f.RuleID == RuleMissingInA || f.RuleID == RuleMissingInB {
			if f.Severity != model.SeverityWarning {
				t.Errorf("without schema, missing key should be warning, got %s", f.Severity)
			}
		}
		if f.RuleID == RuleValueDiffers && f.Severity != model.SeverityInfo {
			t.Errorf("value diff should be info, got %s", f.Severity)
		}
	}

	// Nil files should not panic.
	itemsNil, findingsNil := Diff(nil, nil, nil)
	if len(itemsNil) != 0 || len(findingsNil) != 0 {
		t.Errorf("expected empty diff for nil files, got %d / %d", len(itemsNil), len(findingsNil))
	}

	itemsOneNil, _ := Diff(envA, nil, nil)
	if len(itemsOneNil) != 2 {
		t.Errorf("expected 2 missing_in_b items when fileB is nil, got %d", len(itemsOneNil))
	}
}
