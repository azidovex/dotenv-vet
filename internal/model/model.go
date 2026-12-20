// Package model defines the shared domain types and redaction primitives used
// across dotenv-vet's parser, schema validator, code scanner, secret detector,
// diff engine, reporters, and CLI.
package model

import (
	"fmt"
	"sort"
	"strings"
)

// Exit codes used by the dotenv-vet CLI.
const (
	ExitOK         = 0 // All checks passed with no failing findings.
	ExitFindings   = 1 // One or more error findings (or warnings under --strict).
	ExitUsageError = 2 // Invalid CLI flags, missing files, or configuration error.
)

// QuoteStyle describes how a value was quoted in a .env file.
type QuoteStyle string

const (
	QuoteNone     QuoteStyle = "none"
	QuoteSingle   QuoteStyle = "single"
	QuoteDouble   QuoteStyle = "double"
	QuoteBacktick QuoteStyle = "backtick"
)

// EnvEntry represents a single key-value assignment parsed from a .env file.
// Callers must never emit Value or RawValue directly in user-facing output or
// error messages; always pass values through RedactValue first.
type EnvEntry struct {
	Key              string     `json:"key"`
	Value            string     `json:"-"` // Resolved value; omitted from JSON to prevent accidental secret leaks.
	RawValue         string     `json:"-"` // Raw source value; omitted from JSON to prevent accidental secret leaks.
	Line             int        `json:"line"`
	Column           int        `json:"column"`
	Exported         bool       `json:"exported,omitempty"`
	QuoteStyle       QuoteStyle `json:"quote_style,omitempty"`
	HasInterpolation bool       `json:"has_interpolation,omitempty"`
	Comment          string     `json:"comment,omitempty"`
}

// ParseError represents a syntax or structural error encountered while parsing
// a .env or .env.schema file.
type ParseError struct {
	File    string `json:"file,omitempty"`
	Line    int    `json:"line"`
	Column  int    `json:"column,omitempty"`
	Message string `json:"message"`
}

// Error implements the error interface.
func (e ParseError) Error() string {
	loc := Location{File: e.File, Line: e.Line, Column: e.Column}.String()
	if loc == "" {
		return e.Message
	}
	return fmt.Sprintf("%s: %s", loc, e.Message)
}

// EnvFile holds the parsed contents of a single .env file.
type EnvFile struct {
	Path       string              `json:"path"`
	Entries    []EnvEntry          `json:"entries"`
	ByKey      map[string]EnvEntry `json:"-"`
	Duplicates map[string][]int    `json:"duplicates,omitempty"`
	Errors     []ParseError        `json:"errors,omitempty"`
}

// Get returns the last-defined EnvEntry for key, if present.
func (f *EnvFile) Get(key string) (EnvEntry, bool) {
	if f == nil || f.ByKey == nil {
		return EnvEntry{}, false
	}
	e, ok := f.ByKey[key]
	return e, ok
}

// Keys returns all unique keys in sorted order.
func (f *EnvFile) Keys() []string {
	if f == nil || len(f.ByKey) == 0 {
		return nil
	}
	keys := make([]string, 0, len(f.ByKey))
	for k := range f.ByKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// FieldType identifies the expected value type of a schema rule.
type FieldType string

const (
	TypeString FieldType = "string"
	TypeInt    FieldType = "int"
	TypeFloat  FieldType = "float"
	TypeBool   FieldType = "bool"
	TypeURL    FieldType = "url"
	TypeEmail  FieldType = "email"
	TypePort   FieldType = "port"
	TypeEnum   FieldType = "enum"
	TypeRegex  FieldType = "regex"
)

// IsValid reports whether t is a recognized FieldType.
func (t FieldType) IsValid() bool {
	switch t {
	case TypeString, TypeInt, TypeFloat, TypeBool, TypeURL, TypeEmail, TypePort, TypeEnum, TypeRegex:
		return true
	default:
		return false
	}
}

// FieldRule defines validation constraints for a single environment variable in
// a .env.schema file.
type FieldRule struct {
	Key         string    `json:"key"`
	Type        FieldType `json:"type"`
	Required    bool      `json:"required,omitempty"`
	HasDefault  bool      `json:"has_default,omitempty"`
	Default     string    `json:"default,omitempty"`
	EnumValues  []string  `json:"enum_values,omitempty"`
	Pattern     string    `json:"pattern,omitempty"`
	Min         *float64  `json:"min,omitempty"`
	Max         *float64  `json:"max,omitempty"`
	Secret      bool      `json:"secret,omitempty"`
	Description string    `json:"description,omitempty"`
	Line        int       `json:"line,omitempty"`
}

// Schema holds the parsed rules from a .env.schema file.
type Schema struct {
	Path   string               `json:"path"`
	Rules  map[string]FieldRule `json:"rules"`
	Order  []string             `json:"order,omitempty"`
	Errors []ParseError         `json:"errors,omitempty"`
}

// Severity indicates how serious a Finding is.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
	SeverityInfo    Severity = "info"
)

// Rank returns a numeric priority for sorting severities (higher is more severe).
func (s Severity) Rank() int {
	switch s {
	case SeverityError:
		return 3
	case SeverityWarning:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// Category classifies the subsystem or check that produced a Finding.
type Category string

const (
	CategorySchema  Category = "schema"
	CategoryMissing Category = "missing"
	CategoryUnused  Category = "unused"
	CategorySecret  Category = "secret"
	CategoryDrift   Category = "drift"
	CategoryParse   Category = "parse"
)

// Location pinpoints where a finding or error occurred in a file.
// Line and Column are 1-based; 0 means unavailable.
type Location struct {
	File   string `json:"file,omitempty"`
	Line   int    `json:"line,omitempty"`
	Column int    `json:"column,omitempty"`
}

// String formats the location as "file:line:column", "file:line", or "file".
func (l Location) String() string {
	if l.File == "" {
		if l.Line > 0 && l.Column > 0 {
			return fmt.Sprintf("line %d:%d", l.Line, l.Column)
		}
		if l.Line > 0 {
			return fmt.Sprintf("line %d", l.Line)
		}
		return ""
	}
	if l.Line > 0 && l.Column > 0 {
		return fmt.Sprintf("%s:%d:%d", l.File, l.Line, l.Column)
	}
	if l.Line > 0 {
		return fmt.Sprintf("%s:%d", l.File, l.Line)
	}
	return l.File
}

// Finding represents a single diagnostic reported by dotenv-vet.
// RedactedSnippet must never contain an unredacted secret value.
type Finding struct {
	RuleID          string   `json:"rule_id"`
	Severity        Severity `json:"severity"`
	Category        Category `json:"category"`
	Message         string   `json:"message"`
	Key             string   `json:"key,omitempty"`
	Location        Location `json:"location"`
	Hint            string   `json:"hint,omitempty"`
	RedactedSnippet string   `json:"redacted_snippet,omitempty"`
}

// CodeRef represents a reference to an environment variable discovered in
// source code or configuration files.
type CodeRef struct {
	Key      string `json:"key"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Language string `json:"language"`
	Expr     string `json:"expr"`
}

// DiffKind describes the type of drift between two .env files.
type DiffKind string

const (
	DiffMissingInA DiffKind = "missing_in_a"
	DiffMissingInB DiffKind = "missing_in_b"
	DiffEmptyValue DiffKind = "empty_value"
	DiffValueDiff  DiffKind = "value_diff"
)

// DiffItem records a single difference between two .env files.
// Values are always stored in redacted form.
type DiffItem struct {
	Key       string   `json:"key"`
	Kind      DiffKind `json:"kind"`
	FileA     string   `json:"file_a,omitempty"`
	LineA     int      `json:"line_a,omitempty"`
	FileB     string   `json:"file_b,omitempty"`
	LineB     int      `json:"line_b,omitempty"`
	RedactedA string   `json:"redacted_a,omitempty"`
	RedactedB string   `json:"redacted_b,omitempty"`
	Message   string   `json:"message,omitempty"`
}

// Summary aggregates finding counts for a Report.
type Summary struct {
	Total    int  `json:"total"`
	Errors   int  `json:"errors"`
	Warnings int  `json:"warnings"`
	Info     int  `json:"info"`
	Passed   bool `json:"passed"`
}

// Report is the top-level output structure produced by a dotenv-vet command.
type Report struct {
	Command    string    `json:"command"`
	Target     string    `json:"target"`
	Findings   []Finding `json:"findings"`
	Summary    Summary   `json:"summary"`
	DurationMs int64     `json:"duration_ms"`
}

// ComputeSummary calculates aggregate counts from a slice of findings.
func ComputeSummary(findings []Finding) Summary {
	s := Summary{Total: len(findings)}
	for _, f := range findings {
		switch f.Severity {
		case SeverityError:
			s.Errors++
		case SeverityWarning:
			s.Warnings++
		case SeverityInfo:
			s.Info++
		}
	}
	s.Passed = s.Errors == 0
	return s
}

// Finalize populates Summary and DurationMs on the report.
func (r *Report) Finalize(durationMs int64) {
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	r.Summary = ComputeSummary(r.Findings)
	r.DurationMs = durationMs
}

// ExitCode returns ExitFindings if the report has errors (or warnings when
// strict is true), and ExitOK otherwise.
func (r Report) ExitCode(strict bool) int {
	if r.Summary.Errors > 0 {
		return ExitFindings
	}
	if strict && r.Summary.Warnings > 0 {
		return ExitFindings
	}
	return ExitOK
}

// RedactValue masks a sensitive value so it can be safely included in reports,
// logs, and error messages.
//
// Redaction invariants (enforced in Unicode runes):
//   - Empty string returns "".
//   - Strings of length 1..8 return "***" (0 characters exposed).
//   - Strings of length >= 9 expose at most min(5, len/4) characters, split
//     across prefix and suffix around "***", so at most 5 characters and at
//     most 25% of the value are ever revealed.
//   - Control characters (\r, \n, \t) in exposed slices are replaced with '?'.
func RedactValue(s string) string {
	if s == "" {
		return ""
	}
	runes := []rune(s)
	n := len(runes)
	if n <= 8 {
		return "***"
	}

	maxExpose := n / 4
	if maxExpose > 5 {
		maxExpose = 5
	}
	prefixLen := (maxExpose + 1) / 2
	suffixLen := maxExpose - prefixLen

	prefix := sanitizeRunes(runes[:prefixLen])
	suffix := sanitizeRunes(runes[n-suffixLen:])
	return prefix + "***" + suffix
}

func sanitizeRunes(rs []rune) string {
	var b strings.Builder
	b.Grow(len(rs))
	for _, r := range rs {
		if r < 0x20 || r == 0x7f {
			b.WriteByte('?')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
