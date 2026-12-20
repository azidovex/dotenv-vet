package secrets

import (
	"math"
	"net/url"
	"regexp"
	"strings"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexRe      = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	templateRe = regexp.MustCompile(`^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|<[^>]+>|\[[^\]]+\]|\{\{[^}]+\}\})$`)
	emailRe    = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$`)
	numericRe  = regexp.MustCompile(`^[+-]?\d+(?:\.\d+)?$`)
)

var placeholderSubstrings = []string{
	"changeme",
	"change_me",
	"change-me",
	"placeholder",
	"your-api-key",
	"your_api_key",
	"your-secret",
	"your_secret",
	"your-token",
	"your_token",
	"your-password",
	"your_password",
	"your-key",
	"your_key",
	"replace-me",
	"replace_me",
	"replace-with",
	"replace_with",
	"insert-here",
	"insert_here",
	"put-your",
	"put_your",
	"example",
	"dummy",
	"fake",
	"sample",
	"dev-local",
	"dev_local",
	"dev-placeholder",
	"dev_placeholder",
	"local-dev",
	"local_dev",
	"test-only",
	"test_only",
	"not-a-secret",
	"not_a_secret",
	"todo",
	"fixme",
}

var sensitiveKeyTokens = []string{
	"SECRET",
	"TOKEN",
	"PASSWORD",
	"PASSWD",
	"API_KEY",
	"APIKEY",
	"PRIVATE_KEY",
	"ACCESS_KEY",
	"AUTH_KEY",
	"CLIENT_SECRET",
	"SIGNING_KEY",
	"ENCRYPTION_KEY",
	"MASTER_KEY",
	"WEBHOOK_SECRET",
	"CREDENTIALS",
	"BEARER",
}

// ShannonEntropy computes the Shannon entropy of s in bits per byte.
// Returns 0 for an empty string.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// IsPlaceholder reports whether s looks like an intentional placeholder or
// template value rather than a real credential.
func IsPlaceholder(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return true
	}
	if templateRe.MatchString(trimmed) {
		return true
	}
	if isRepeatedChar(trimmed) {
		return true
	}
	lower := strings.ToLower(trimmed)
	if lower == "xxx" || lower == "xxxx" || lower == "none" || lower == "null" || lower == "nil" || lower == "true" || lower == "false" {
		return true
	}
	for _, sub := range placeholderSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// IsSafeValue reports whether s is a non-secret structured value (such as a
// UUID, file path, normal URL without embedded password, email, or number)
// that should not trigger generic entropy alerts.
func IsSafeValue(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return true
	}
	if uuidRe.MatchString(trimmed) {
		return true
	}
	if emailRe.MatchString(trimmed) {
		return true
	}
	if numericRe.MatchString(trimmed) {
		return true
	}
	// File paths (Unix or Windows style)
	if strings.HasPrefix(trimmed, "/") ||
		strings.HasPrefix(trimmed, "./") ||
		strings.HasPrefix(trimmed, "../") ||
		strings.HasPrefix(trimmed, "~/") {
		return true
	}
	// Normal URLs without embedded passwords
	if strings.Contains(trimmed, "://") {
		if u, err := url.Parse(trimmed); err == nil && u.Scheme != "" {
			if u.User == nil {
				return true
			}
			if _, hasPass := u.User.Password(); !hasPass {
				return true
			}
		}
	}
	return false
}

// IsSensitiveKey reports whether an environment variable or config key name
// suggests it holds a secret (e.g. API_KEY, JWT_SECRET, DB_PASSWORD).
func IsSensitiveKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "" {
		return false
	}
	for _, tok := range sensitiveKeyTokens {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	return false
}

func isHexString(s string) bool {
	return len(s) > 0 && hexRe.MatchString(s)
}

func isRepeatedChar(s string) bool {
	if len(s) < 3 {
		return false
	}
	first := s[0]
	for i := 1; i < len(s); i++ {
		if s[i] != first {
			return false
		}
	}
	return true
}

func isTemplateValue(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return true
	}
	return templateRe.MatchString(trimmed) || isRepeatedChar(trimmed)
}
