// Package diff compares two parsed .env files (e.g. .env vs .env.example or
// staging vs production) and reports structural drift with strict redaction.
package diff

import (
	"fmt"
	"sort"

	"github.com/azidovex/dotenv-vet/internal/model"
)

// Drift rule IDs emitted by Diff.
const (
	RuleMissingInB   = "DRF001"
	RuleMissingInA   = "DRF002"
	RuleEmptyValue   = "DRF003"
	RuleValueDiffers = "DRF004"
)

// Diff compares fileA and fileB (optionally guided by schema) and returns
// deterministic DiffItems and Findings.
//
// Security invariant: raw values are never included in DiffItem or Finding
// fields; all value previews pass through model.RedactValue.
func Diff(fileA, fileB *model.EnvFile, schema *model.Schema) ([]model.DiffItem, []model.Finding) {
	pathA := "<fileA>"
	if fileA != nil && fileA.Path != "" {
		pathA = fileA.Path
	}
	pathB := "<fileB>"
	if fileB != nil && fileB.Path != "" {
		pathB = fileB.Path
	}

	keySet := make(map[string]struct{})
	if fileA != nil {
		for k := range fileA.ByKey {
			keySet[k] = struct{}{}
		}
	}
	if fileB != nil {
		for k := range fileB.ByKey {
			keySet[k] = struct{}{}
		}
	}

	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var items []model.DiffItem
	var findings []model.Finding

	for _, k := range keys {
		entryA, inA := fileA.Get(k)
		entryB, inB := fileB.Get(k)

		rule, hasRule := lookupRule(schema, k)
		isRequiredNoDefault := hasRule && rule.Required && !rule.HasDefault

		switch {
		case inA && !inB:
			redA := model.RedactValue(entryA.Value)
			msg := fmt.Sprintf("key %q is present in %s but missing in %s", k, pathA, pathB)
			items = append(items, model.DiffItem{
				Key:       k,
				Kind:      model.DiffMissingInB,
				FileA:     pathA,
				LineA:     entryA.Line,
				FileB:     pathB,
				RedactedA: redA,
				Message:   msg,
			})
			sev := model.SeverityWarning
			if isRequiredNoDefault {
				sev = model.SeverityError
			}
			findings = append(findings, model.Finding{
				RuleID:   RuleMissingInB,
				Severity: sev,
				Category: model.CategoryDrift,
				Key:      k,
				Message:  msg,
				Location: model.Location{
					File:   pathA,
					Line:   entryA.Line,
					Column: entryA.Column,
				},
				Hint:            fmt.Sprintf("Add %s to %s or remove it from %s if unused.", k, pathB, pathA),
				RedactedSnippet: fmt.Sprintf("%s=%s", k, redA),
			})

		case !inA && inB:
			redB := model.RedactValue(entryB.Value)
			msg := fmt.Sprintf("key %q is missing in %s but present in %s", k, pathA, pathB)
			items = append(items, model.DiffItem{
				Key:       k,
				Kind:      model.DiffMissingInA,
				FileA:     pathA,
				FileB:     pathB,
				LineB:     entryB.Line,
				RedactedB: redB,
				Message:   msg,
			})
			sev := model.SeverityWarning
			if isRequiredNoDefault {
				sev = model.SeverityError
			}
			findings = append(findings, model.Finding{
				RuleID:   RuleMissingInA,
				Severity: sev,
				Category: model.CategoryDrift,
				Key:      k,
				Message:  msg,
				Location: model.Location{
					File:   pathB,
					Line:   entryB.Line,
					Column: entryB.Column,
				},
				Hint:            fmt.Sprintf("Add %s to %s to match %s.", k, pathA, pathB),
				RedactedSnippet: fmt.Sprintf("%s=%s", k, redB),
			})

		default:
			// Present in both fileA and fileB.
			redA := model.RedactValue(entryA.Value)
			redB := model.RedactValue(entryB.Value)

			if hasRule && rule.Required {
				if entryA.Value == "" {
					sev := model.SeverityError
					if rule.HasDefault {
						sev = model.SeverityWarning
					}
					msg := fmt.Sprintf("required key %q has an empty value in %s", k, pathA)
					items = append(items, model.DiffItem{
						Key:       k,
						Kind:      model.DiffEmptyValue,
						FileA:     pathA,
						LineA:     entryA.Line,
						FileB:     pathB,
						LineB:     entryB.Line,
						RedactedA: redA,
						RedactedB: redB,
						Message:   msg,
					})
					findings = append(findings, model.Finding{
						RuleID:   RuleEmptyValue,
						Severity: sev,
						Category: model.CategoryDrift,
						Key:      k,
						Message:  msg,
						Location: model.Location{
							File:   pathA,
							Line:   entryA.Line,
							Column: entryA.Column,
						},
						Hint: fmt.Sprintf("Set a non-empty value for %s in %s.", k, pathA),
					})
				}
				if entryB.Value == "" {
					sev := model.SeverityError
					if rule.HasDefault {
						sev = model.SeverityWarning
					}
					msg := fmt.Sprintf("required key %q has an empty value in %s", k, pathB)
					items = append(items, model.DiffItem{
						Key:       k,
						Kind:      model.DiffEmptyValue,
						FileA:     pathA,
						LineA:     entryA.Line,
						FileB:     pathB,
						LineB:     entryB.Line,
						RedactedA: redA,
						RedactedB: redB,
						Message:   msg,
					})
					findings = append(findings, model.Finding{
						RuleID:   RuleEmptyValue,
						Severity: sev,
						Category: model.CategoryDrift,
						Key:      k,
						Message:  msg,
						Location: model.Location{
							File:   pathB,
							Line:   entryB.Line,
							Column: entryB.Column,
						},
						Hint: fmt.Sprintf("Set a non-empty value for %s in %s.", k, pathB),
					})
				}
			}

			if entryA.Value != entryB.Value {
				msg := fmt.Sprintf("key %q has different values between %s and %s", k, pathA, pathB)
				items = append(items, model.DiffItem{
					Key:       k,
					Kind:      model.DiffValueDiff,
					FileA:     pathA,
					LineA:     entryA.Line,
					FileB:     pathB,
					LineB:     entryB.Line,
					RedactedA: redA,
					RedactedB: redB,
					Message:   msg,
				})
				findings = append(findings, model.Finding{
					RuleID:   RuleValueDiffers,
					Severity: model.SeverityInfo,
					Category: model.CategoryDrift,
					Key:      k,
					Message:  msg,
					Location: model.Location{
						File:   pathA,
						Line:   entryA.Line,
						Column: entryA.Column,
					},
					Hint:            fmt.Sprintf("Verify whether %s is intentionally different between %s and %s.", k, pathA, pathB),
					RedactedSnippet: fmt.Sprintf("%s: %s != %s", k, redA, redB),
				})
			}
		}
	}

	return items, findings
}

func lookupRule(schema *model.Schema, key string) (model.FieldRule, bool) {
	if schema == nil || schema.Rules == nil {
		return model.FieldRule{}, false
	}
	r, ok := schema.Rules[key]
	return r, ok
}
