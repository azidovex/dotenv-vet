package secrets

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/azidovex/dotenv-vet/internal/model"
)

// RuleCustomPattern is the rule ID for findings from custom_patterns.
const RuleCustomPattern = "secret/custom-pattern"

// CustomPattern is a user-defined secret pattern from .dotenv-vet.toml.
type CustomPattern struct {
	Name string
	re   *regexp.Regexp
}

// CompileCustomPatterns compiles RE2 patterns. It returns an error for an
// invalid or empty expression.
func CompileCustomPatterns(patterns []string) ([]CustomPattern, error) {
	var out []CustomPattern
	for i, p := range patterns {
		name := fmt.Sprintf("custom pattern %d", i+1)
		expr := p
		if strings.TrimSpace(expr) == "" {
			return nil, fmt.Errorf("custom pattern %q is empty", p)
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, fmt.Errorf("invalid custom pattern %q: %w", p, err)
		}
		out = append(out, CustomPattern{Name: name, re: re})
	}
	return out, nil
}

// customFindings reports matches of user-defined patterns on a line. Matched
// values are redacted with model.RedactValue, like the curated patterns.
func customFindings(filename string, lineNum int, line, knownKey string, patterns []CustomPattern) []model.Finding {
	var findings []model.Finding
	for _, cp := range patterns {
		for _, m := range cp.re.FindAllString(line, -1) {
			if m == "" {
				continue
			}
			findings = append(findings, model.Finding{
				RuleID:          RuleCustomPattern,
				Severity:        model.SeverityError,
				Category:        model.CategorySecret,
				Message:         fmt.Sprintf("potential secret matching %s detected", cp.Name),
				Key:             knownKey,
				Location:        model.Location{File: filename, Line: lineNum},
				Hint:            "Replace the internal token with a placeholder or load it from a secret manager.",
				RedactedSnippet: redactMatchSnippet(knownKey, RuleCustomPattern, m),
			})
		}
	}
	return findings
}

func keyAllowlisted(key string, allow []string) bool {
	if key == "" {
		return false
	}
	for _, a := range allow {
		if a == key {
			return true
		}
		if ok, err := path.Match(a, key); err == nil && ok {
			return true
		}
	}
	return false
}

// pathAllowlisted matches a file path against allowlist entries: an exact
// path, a path.Match glob, or "dir/**" for a directory tree.
func pathAllowlisted(file string, allow []string) bool {
	if file == "" {
		return false
	}
	f := strings.TrimPrefix(filepathSlash(file), "./")
	for _, a := range allow {
		a = strings.TrimPrefix(filepathSlash(a), "./")
		if a == "" {
			continue
		}
		if a == f {
			return true
		}
		if strings.HasSuffix(a, "/**") && strings.HasPrefix(f, strings.TrimSuffix(a, "**")) {
			return true
		}
		if ok, err := path.Match(a, f); err == nil && ok {
			return true
		}
		if ok, err := path.Match(a, path.Base(f)); err == nil && ok && !strings.Contains(a, "/") {
			return true
		}
	}
	return false
}

func filepathSlash(p string) string {
	return strings.ReplaceAll(p, "\\", "/")
}

func filterAllowed(findings []model.Finding, allowKeys []string) []model.Finding {
	if len(allowKeys) == 0 || len(findings) == 0 {
		return findings
	}
	out := findings[:0]
	for _, f := range findings {
		if keyAllowlisted(f.Key, allowKeys) {
			continue
		}
		out = append(out, f)
	}
	return out
}
