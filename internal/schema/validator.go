package schema

import (
	"fmt"
	"math"
	"net/mail"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/azidovex/dotenv-vet/internal/model"
)

// Schema validation rule IDs.
const (
	RuleMissingRequired = "SCH001"
	RuleInvalidType     = "SCH002"
	RuleOutOfRange      = "SCH003"
	RuleInvalidEnum     = "SCH004"
	RuleRegexMismatch   = "SCH005"
	RuleUnknownKey      = "SCH006"
	RuleDuplicateKey    = "SCH007"
)

// ValidateOptions controls optional validation behaviors.
type ValidateOptions struct {
	// Strict reports keys present in the .env file that are not declared in the schema.
	Strict bool

	// AllowDuplicates suppresses warnings for duplicate keys in the .env file.
	AllowDuplicates bool
}

// Validate checks env against schema and returns deterministic diagnostics.
//
// Security invariant: raw values from env (especially for secret-flagged fields)
// are never included in Finding.Message, Finding.Hint, or Finding.RedactedSnippet;
// any value preview is always passed through model.RedactValue.
func Validate(env *model.EnvFile, schema *model.Schema, opts ValidateOptions) []model.Finding {
	if env == nil || schema == nil {
		return nil
	}

	var findings []model.Finding

	// 1. Validate duplicate keys in env unless explicitly allowed.
	if !opts.AllowDuplicates && len(env.Duplicates) > 0 {
		dupKeys := make([]string, 0, len(env.Duplicates))
		for k := range env.Duplicates {
			dupKeys = append(dupKeys, k)
		}
		sort.Strings(dupKeys)
		for _, k := range dupKeys {
			lines := env.Duplicates[k]
			if len(lines) < 2 {
				continue
			}
			lineStrs := make([]string, len(lines))
			for i, ln := range lines {
				lineStrs[i] = strconv.Itoa(ln)
			}
			findings = append(findings, model.Finding{
				RuleID:   RuleDuplicateKey,
				Severity: model.SeverityWarning,
				Category: model.CategoryParse,
				Key:      k,
				Message:  fmt.Sprintf("duplicate key %q defined on lines %s (last definition wins)", k, strings.Join(lineStrs, ", ")),
				Location: model.Location{
					File: env.Path,
					Line: lines[len(lines)-1],
				},
				Hint: "Remove duplicate assignments so only one definition remains.",
			})
		}
	}

	// 2. Validate every rule in schema in deterministic order.
	orderedKeys := schemaKeyOrder(schema)
	for _, key := range orderedKeys {
		rule := schema.Rules[key]
		entry, exists := env.Get(key)

		if !exists || entry.Value == "" {
			if rule.Required {
				if rule.HasDefault {
					loc := model.Location{File: env.Path}
					if exists {
						loc.Line = entry.Line
						loc.Column = entry.Column
					}
					findings = append(findings, model.Finding{
						RuleID:   RuleMissingRequired,
						Severity: model.SeverityInfo,
						Category: model.CategorySchema,
						Key:      key,
						Message:  fmt.Sprintf("required key %q is unset; schema default will apply", key),
						Location: loc,
						Hint:     fmt.Sprintf("Set %s explicitly in %s if you do not want the default value.", key, env.Path),
					})
				} else {
					loc := model.Location{File: env.Path}
					msg := fmt.Sprintf("missing required key %q", key)
					if exists {
						loc.Line = entry.Line
						loc.Column = entry.Column
						msg = fmt.Sprintf("required key %q has an empty value", key)
					}
					findings = append(findings, model.Finding{
						RuleID:   RuleMissingRequired,
						Severity: model.SeverityError,
						Category: model.CategorySchema,
						Key:      key,
						Message:  msg,
						Location: loc,
						Hint:     fmt.Sprintf("Provide a non-empty %s value for %s.", rule.Type, key),
					})
				}
			}
			continue
		}

		// Key exists and has a non-empty value; validate type and constraints.
		findings = append(findings, validateEntry(env.Path, entry, rule)...)
	}

	// 3. In strict mode, flag keys present in env that are not defined in schema.
	if opts.Strict {
		for _, k := range env.Keys() {
			if _, ok := schema.Rules[k]; ok {
				continue
			}
			entry, _ := env.Get(k)
			findings = append(findings, model.Finding{
				RuleID:   RuleUnknownKey,
				Severity: model.SeverityWarning,
				Category: model.CategorySchema,
				Key:      k,
				Message:  fmt.Sprintf("key %q is not defined in schema %s", k, schema.Path),
				Location: model.Location{
					File:   env.Path,
					Line:   entry.Line,
					Column: entry.Column,
				},
				Hint:            fmt.Sprintf("Add %s to %s or remove it from %s.", k, schema.Path, env.Path),
				RedactedSnippet: formatRedactedSnippet(entry.Key, entry.Value),
			})
		}
	}

	return findings
}

func schemaKeyOrder(s *model.Schema) []string {
	if len(s.Order) > 0 {
		seen := make(map[string]bool, len(s.Order))
		keys := make([]string, 0, len(s.Rules))
		for _, k := range s.Order {
			if _, ok := s.Rules[k]; ok && !seen[k] {
				keys = append(keys, k)
				seen[k] = true
			}
		}
		if len(keys) < len(s.Rules) {
			extra := make([]string, 0, len(s.Rules)-len(keys))
			for k := range s.Rules {
				if !seen[k] {
					extra = append(extra, k)
				}
			}
			sort.Strings(extra)
			keys = append(keys, extra...)
		}
		return keys
	}
	keys := make([]string, 0, len(s.Rules))
	for k := range s.Rules {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func validateEntry(file string, entry model.EnvEntry, rule model.FieldRule) []model.Finding {
	loc := model.Location{
		File:   file,
		Line:   entry.Line,
		Column: entry.Column,
	}
	snippet := formatRedactedSnippet(entry.Key, entry.Value)

	switch rule.Type {
	case model.TypeString:
		if !utf8.ValidString(entry.Value) {
			return []model.Finding{{
				RuleID:          RuleInvalidType,
				Severity:        model.SeverityError,
				Category:        model.CategorySchema,
				Key:             entry.Key,
				Message:         fmt.Sprintf("key %q must be a valid UTF-8 string", entry.Key),
				Location:        loc,
				Hint:            "Ensure the value is valid UTF-8.",
				RedactedSnippet: snippet,
			}}
		}
		runeLen := float64(utf8.RuneCountInString(entry.Value))
		return checkRange(entry.Key, runeLen, "length", rule.Min, rule.Max, loc, snippet)

	case model.TypeInt:
		n, err := strconv.ParseInt(entry.Value, 10, 64)
		if err != nil {
			return []model.Finding{{
				RuleID:          RuleInvalidType,
				Severity:        model.SeverityError,
				Category:        model.CategorySchema,
				Key:             entry.Key,
				Message:         fmt.Sprintf("key %q must be a valid base-10 integer", entry.Key),
				Location:        loc,
				Hint:            fmt.Sprintf("Set %s to an integer (e.g. 42).", entry.Key),
				RedactedSnippet: snippet,
			}}
		}
		return checkRange(entry.Key, float64(n), "value", rule.Min, rule.Max, loc, snippet)

	case model.TypeFloat:
		f, err := strconv.ParseFloat(entry.Value, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return []model.Finding{{
				RuleID:          RuleInvalidType,
				Severity:        model.SeverityError,
				Category:        model.CategorySchema,
				Key:             entry.Key,
				Message:         fmt.Sprintf("key %q must be a valid finite floating-point number", entry.Key),
				Location:        loc,
				Hint:            fmt.Sprintf("Set %s to a decimal number (e.g. 3.14).", entry.Key),
				RedactedSnippet: snippet,
			}}
		}
		return checkRange(entry.Key, f, "value", rule.Min, rule.Max, loc, snippet)

	case model.TypeBool:
		if !isValidBool(entry.Value) {
			return []model.Finding{{
				RuleID:          RuleInvalidType,
				Severity:        model.SeverityError,
				Category:        model.CategorySchema,
				Key:             entry.Key,
				Message:         fmt.Sprintf("key %q must be a boolean (true/false, 1/0, yes/no, on/off)", entry.Key),
				Location:        loc,
				Hint:            fmt.Sprintf("Set %s to true or false.", entry.Key),
				RedactedSnippet: snippet,
			}}
		}
		return nil

	case model.TypePort:
		p, err := strconv.ParseInt(entry.Value, 10, 64)
		if err != nil || p < 1 || p > 65535 {
			return []model.Finding{{
				RuleID:          RuleInvalidType,
				Severity:        model.SeverityError,
				Category:        model.CategorySchema,
				Key:             entry.Key,
				Message:         fmt.Sprintf("key %q must be a valid TCP/UDP port (integer between 1 and 65535)", entry.Key),
				Location:        loc,
				Hint:            fmt.Sprintf("Set %s to a port number between 1 and 65535 (e.g. 8080).", entry.Key),
				RedactedSnippet: snippet,
			}}
		}
		return checkRange(entry.Key, float64(p), "port", rule.Min, rule.Max, loc, snippet)

	case model.TypeURL:
		if !isValidURL(entry.Value) {
			return []model.Finding{{
				RuleID:          RuleInvalidType,
				Severity:        model.SeverityError,
				Category:        model.CategorySchema,
				Key:             entry.Key,
				Message:         fmt.Sprintf("key %q must be a valid URL with scheme and host", entry.Key),
				Location:        loc,
				Hint:            fmt.Sprintf("Set %s to a full URL (e.g. https://example.com or postgres://localhost:5432/db).", entry.Key),
				RedactedSnippet: snippet,
			}}
		}
		return nil

	case model.TypeEmail:
		if !isValidEmail(entry.Value) {
			return []model.Finding{{
				RuleID:          RuleInvalidType,
				Severity:        model.SeverityError,
				Category:        model.CategorySchema,
				Key:             entry.Key,
				Message:         fmt.Sprintf("key %q must be a valid email address", entry.Key),
				Location:        loc,
				Hint:            fmt.Sprintf("Set %s to a valid email address (e.g. user@example.com).", entry.Key),
				RedactedSnippet: snippet,
			}}
		}
		return nil

	case model.TypeEnum:
		for _, allowed := range rule.EnumValues {
			if entry.Value == allowed {
				return nil
			}
		}
		return []model.Finding{{
			RuleID:          RuleInvalidEnum,
			Severity:        model.SeverityError,
			Category:        model.CategorySchema,
			Key:             entry.Key,
			Message:         fmt.Sprintf("key %q value is not one of the allowed enum values (%s)", entry.Key, strings.Join(rule.EnumValues, ", ")),
			Location:        loc,
			Hint:            fmt.Sprintf("Set %s to one of: %s.", entry.Key, strings.Join(rule.EnumValues, ", ")),
			RedactedSnippet: snippet,
		}}

	case model.TypeRegex:
		re, err := regexp.Compile(rule.Pattern)
		if err != nil {
			return []model.Finding{{
				RuleID:          RuleRegexMismatch,
				Severity:        model.SeverityError,
				Category:        model.CategorySchema,
				Key:             entry.Key,
				Message:         fmt.Sprintf("schema rule for key %q has an invalid regex pattern: %v", entry.Key, err),
				Location:        loc,
				Hint:            "Fix the regular expression in the schema file.",
				RedactedSnippet: snippet,
			}}
		}
		if !re.MatchString(entry.Value) {
			return []model.Finding{{
				RuleID:          RuleRegexMismatch,
				Severity:        model.SeverityError,
				Category:        model.CategorySchema,
				Key:             entry.Key,
				Message:         fmt.Sprintf("key %q does not match required pattern %q", entry.Key, rule.Pattern),
				Location:        loc,
				Hint:            fmt.Sprintf("Update %s to match regex %q.", entry.Key, rule.Pattern),
				RedactedSnippet: snippet,
			}}
		}
		return nil

	default:
		return []model.Finding{{
			RuleID:          RuleInvalidType,
			Severity:        model.SeverityError,
			Category:        model.CategorySchema,
			Key:             entry.Key,
			Message:         fmt.Sprintf("schema rule for key %q has unsupported type %q", entry.Key, rule.Type),
			Location:        loc,
			Hint:            "Use a supported schema type (string, int, float, bool, url, email, port, enum, regex).",
			RedactedSnippet: snippet,
		}}
	}
}

func checkRange(key string, val float64, metric string, minVal, maxVal *float64, loc model.Location, snippet string) []model.Finding {
	var findings []model.Finding
	if minVal != nil && val < *minVal {
		findings = append(findings, model.Finding{
			RuleID:          RuleOutOfRange,
			Severity:        model.SeverityError,
			Category:        model.CategorySchema,
			Key:             key,
			Message:         fmt.Sprintf("key %q %s is below minimum (%g)", key, metric, *minVal),
			Location:        loc,
			Hint:            fmt.Sprintf("Ensure %s %s is at least %g.", key, metric, *minVal),
			RedactedSnippet: snippet,
		})
	}
	if maxVal != nil && val > *maxVal {
		findings = append(findings, model.Finding{
			RuleID:          RuleOutOfRange,
			Severity:        model.SeverityError,
			Category:        model.CategorySchema,
			Key:             key,
			Message:         fmt.Sprintf("key %q %s exceeds maximum (%g)", key, metric, *maxVal),
			Location:        loc,
			Hint:            fmt.Sprintf("Ensure %s %s is at most %g.", key, metric, *maxVal),
			RedactedSnippet: snippet,
		})
	}
	return findings
}

func formatRedactedSnippet(key, val string) string {
	return fmt.Sprintf("%s=%s", key, model.RedactValue(val))
}

func isValidBool(s string) bool {
	switch strings.ToLower(s) {
	case "true", "false", "1", "0", "yes", "no", "on", "off":
		return true
	default:
		return false
	}
}

func isValidURL(s string) bool {
	if strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	if u.Scheme == "" {
		return false
	}
	if u.Host == "" && u.Opaque == "" {
		return false
	}
	return true
}

func isValidEmail(s string) bool {
	if strings.ContainsAny(s, " \t\r\n<>") {
		return false
	}
	addr, err := mail.ParseAddress(s)
	if err != nil {
		return false
	}
	if addr.Name != "" || addr.Address != s {
		return false
	}
	at := strings.LastIndexByte(addr.Address, '@')
	if at <= 0 || at >= len(addr.Address)-1 {
		return false
	}
	domain := addr.Address[at+1:]
	if !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return false
	}
	return true
}
