package secrets

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/azidovex/dotenv-vet/internal/model"
)

// Rule IDs emitted by the secrets package.
const (
	RuleAWSAccessKey = "secret/aws-access-key"
	RuleGitHubToken  = "secret/github-token"
	RuleStripeKey    = "secret/stripe-key"
	RuleOpenAIKey    = "secret/openai-key"
	RuleSlackToken   = "secret/slack-token"
	RuleGCPAPIKey    = "secret/gcp-api-key"
	RuleJWT          = "secret/jwt"
	RulePrivateKey   = "secret/private-key"
	RuleDatabaseURL  = "secret/database-url"
	RuleHighEntropy  = "secret/high-entropy"
)

type patternRule struct {
	id       string
	name     string
	severity model.Severity
	re       *regexp.Regexp
	hint     string
}

var providerPatterns = []patternRule{
	{
		id:       RuleAWSAccessKey,
		name:     "AWS Access Key ID",
		severity: model.SeverityError,
		re:       regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		hint:     "Rotate the AWS access key and load credentials via IAM roles or a secret manager.",
	},
	{
		id:       RuleGitHubToken,
		name:     "GitHub Personal Access Token",
		severity: model.SeverityError,
		re:       regexp.MustCompile(`\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b`),
		hint:     "Revoke the GitHub token immediately and inject it via CI secrets.",
	},
	{
		id:       RuleStripeKey,
		name:     "Stripe Live API Key",
		severity: model.SeverityError,
		re:       regexp.MustCompile(`\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b`),
		hint:     "Roll the Stripe live key immediately and store it in a secret manager.",
	},
	{
		id:       RuleStripeKey,
		name:     "Stripe Test API Key",
		severity: model.SeverityWarning,
		re:       regexp.MustCompile(`\bsk_test_[A-Za-z0-9]{16,}\b`),
		hint:     "Avoid committing Stripe test keys; use a placeholder in tracked files.",
	},
	{
		id:       RuleOpenAIKey,
		name:     "OpenAI / AI Provider API Key",
		severity: model.SeverityError,
		re:       regexp.MustCompile(`\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b`),
		hint:     "Revoke the API key and inject it from your secret store at runtime.",
	},
	{
		id:       RuleSlackToken,
		name:     "Slack Token",
		severity: model.SeverityError,
		re:       regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
		hint:     "Revoke the Slack token and store it outside version control.",
	},
	{
		id:       RuleGCPAPIKey,
		name:     "Google Cloud API Key",
		severity: model.SeverityError,
		re:       regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`),
		hint:     "Restrict or rotate the Google Cloud API key and remove it from tracked files.",
	},
	{
		id:       RuleJWT,
		name:     "JSON Web Token (JWT)",
		severity: model.SeverityError,
		re:       regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
		hint:     "Remove hardcoded JWT tokens from configuration and source files.",
	},
	{
		id:       RulePrivateKey,
		name:     "PEM Private Key",
		severity: model.SeverityError,
		re:       regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----`),
		hint:     "Remove the private key from the repository, rotate it, and mount it via a secret manager.",
	},
}

// dbURLRe matches database/broker URLs containing an embedded username:password@host.
var dbURLRe = regexp.MustCompile(`\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://)([^:/@\s]+):([^@\s]+)@([^\s"'` + "`" + `]+)`)

// kvAssignRe matches KEY=VALUE assignments (with optional leading `export `).
var kvAssignRe = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$`)

// scanLine inspects a single line (optionally with a pre-parsed key/value) and
// returns findings with strictly redacted snippets.
func scanLine(filename string, lineNum int, line string, knownKey string, knownVal string, checkEntropy bool) []model.Finding {
	if isSuppressedLine(line) {
		return nil
	}

	var findings []model.Finding
	matchedProvider := false

	// 1. Check database URLs with embedded passwords.
	for _, m := range dbURLRe.FindAllStringSubmatch(line, -1) {
		scheme, user, pass, host := m[1], m[2], m[3], m[4]
		if isTemplateValue(pass) || strings.EqualFold(pass, "changeme") || strings.EqualFold(pass, "placeholder") {
			continue
		}
		matchedProvider = true
		redactedURL := fmt.Sprintf("%s%s:%s@%s", scheme, user, model.RedactValue(pass), host)
		snippet := redactedURL
		if knownKey != "" {
			snippet = fmt.Sprintf("%s=%s", knownKey, redactedURL)
		}
		findings = append(findings, model.Finding{
			RuleID:          RuleDatabaseURL,
			Severity:        model.SeverityError,
			Category:        model.CategorySecret,
			Message:         "database URL contains an embedded password",
			Key:             knownKey,
			Location:        model.Location{File: filename, Line: lineNum},
			Hint:            "Remove credentials from connection URLs in tracked files or use placeholder values.",
			RedactedSnippet: snippet,
		})
	}

	// 2. Check curated high-precision provider patterns.
	for _, rule := range providerPatterns {
		matches := rule.re.FindAllString(line, -1)
		for _, match := range matches {
			if rule.id == RuleOpenAIKey && IsPlaceholder(match) {
				continue
			}
			matchedProvider = true
			snippet := redactMatchSnippet(knownKey, rule.id, match)
			findings = append(findings, model.Finding{
				RuleID:          rule.id,
				Severity:        rule.severity,
				Category:        model.CategorySecret,
				Message:         fmt.Sprintf("potential %s detected", rule.name),
				Key:             knownKey,
				Location:        model.Location{File: filename, Line: lineNum},
				Hint:            rule.hint,
				RedactedSnippet: snippet,
			})
		}
	}

	// 3. Check Shannon entropy on key-value assignments when no specific provider
	// pattern already flagged the line.
	if checkEntropy && !matchedProvider {
		key, val := knownKey, knownVal
		if key == "" && val == "" {
			key, val = extractKVFromLine(line)
		}
		if f, ok := checkEntropyValue(filename, lineNum, key, val); ok {
			findings = append(findings, f)
		}
	}

	return findings
}

func checkEntropyValue(filename string, lineNum int, key, val string) (model.Finding, bool) {
	val = strings.TrimSpace(val)
	if len(val) < 16 {
		return model.Finding{}, false
	}
	if IsPlaceholder(val) || IsSafeValue(val) {
		return model.Finding{}, false
	}

	entropy := ShannonEntropy(val)
	sensitive := IsSensitiveKey(key)

	if sensitive {
		// Hex secrets have a theoretical max entropy of 4.0 bits/char.
		if isHexString(val) && len(val) >= 24 && entropy >= 3.4 {
			return highEntropyFinding(filename, lineNum, key, val, model.SeverityError, entropy), true
		}
		if len(val) >= 16 && entropy >= 4.0 {
			return highEntropyFinding(filename, lineNum, key, val, model.SeverityError, entropy), true
		}
		return model.Finding{}, false
	}

	// Non-sensitive key name: require longer length and higher entropy to avoid false positives.
	if len(val) >= 24 && entropy >= 4.8 {
		return highEntropyFinding(filename, lineNum, key, val, model.SeverityWarning, entropy), true
	}
	return model.Finding{}, false
}

func highEntropyFinding(filename string, lineNum int, key, val string, sev model.Severity, entropy float64) model.Finding {
	msg := fmt.Sprintf("high-entropy secret detected (entropy=%.2f)", entropy)
	if key != "" {
		msg = fmt.Sprintf("high-entropy secret detected for key %q (entropy=%.2f)", key, entropy)
	}
	return model.Finding{
		RuleID:          RuleHighEntropy,
		Severity:        sev,
		Category:        model.CategorySecret,
		Message:         msg,
		Key:             key,
		Location:        model.Location{File: filename, Line: lineNum},
		Hint:            "Replace with a placeholder value or add '# dotenv-vet:ignore-secret' if this is intentionally non-sensitive.",
		RedactedSnippet: redactMatchSnippet(key, RuleHighEntropy, val),
	}
}

func redactMatchSnippet(key, ruleID, secret string) string {
	if ruleID == RulePrivateKey {
		if key != "" {
			return fmt.Sprintf("%s=%s [REDACTED]", key, secret)
		}
		return secret + " [REDACTED]"
	}
	redacted := model.RedactValue(secret)
	if key != "" {
		return fmt.Sprintf("%s=%s", key, redacted)
	}
	return redacted
}

func isSuppressedLine(line string) bool {
	lower := strings.ToLower(line)
	return strings.Contains(lower, "dotenv-vet:ignore-secret") ||
		strings.Contains(lower, "dotenv-vet:ignore")
}

func extractKVFromLine(line string) (string, string) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
		return "", ""
	}
	m := kvAssignRe.FindStringSubmatch(trimmed)
	if len(m) < 3 {
		return "", ""
	}
	key := m[1]
	rawVal := strings.TrimSpace(m[2])
	// Strip surrounding matching quotes.
	if len(rawVal) >= 2 {
		if (rawVal[0] == '"' && rawVal[len(rawVal)-1] == '"') ||
			(rawVal[0] == '\'' && rawVal[len(rawVal)-1] == '\'') ||
			(rawVal[0] == '`' && rawVal[len(rawVal)-1] == '`') {
			return key, rawVal[1 : len(rawVal)-1]
		}
	}
	// Strip unquoted inline comment (" #...").
	if idx := strings.Index(rawVal, " #"); idx >= 0 {
		rawVal = strings.TrimSpace(rawVal[:idx])
	}
	return key, rawVal
}
