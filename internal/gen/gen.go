// Package gen generates sanitized .env.example files and inferred .env.schema
// files from parsed .env files and source code references.
package gen

import (
	"fmt"
	"math"
	"net/mail"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/azidovex/dotenv-vet/internal/model"
	"github.com/azidovex/dotenv-vet/internal/secrets"
)

// GenExample produces a sanitized .env.example from env (and optional schema).
// Comments and key order are preserved, while all secret or sensitive values
// are stripped and replaced with safe placeholders. Raw secret values are never
// emitted.
func GenExample(env *model.EnvFile, schema *model.Schema) string {
	if env == nil || len(env.Entries) == 0 {
		return ""
	}

	flaggedSecrets := detectSecretKeys(env)
	entries := deduplicateOrdered(env)

	var b strings.Builder
	for i, e := range entries {
		if i > 0 && e.Comment != "" {
			b.WriteByte('\n')
		}
		writeComment(&b, e.Comment)

		var rule model.FieldRule
		var hasRule bool
		if schema != nil && schema.Rules != nil {
			rule, hasRule = schema.Rules[e.Key]
		}

		isSecret := (hasRule && rule.Secret) ||
			secrets.IsSensitiveKey(e.Key) ||
			flaggedSecrets[e.Key]

		var val string
		if isSecret {
			val = placeholderForKey(e.Key)
		} else {
			val = e.Value
			if val == "" && hasRule && rule.HasDefault {
				val = rule.Default
			}
			val = formatEnvValue(val)
		}

		if e.Exported {
			b.WriteString("export ")
		}
		fmt.Fprintf(&b, "%s=%s\n", e.Key, val)
	}

	return b.String()
}

// GenSchema infers a typed .env.schema from an existing parsed .env file.
// It infers port, bool, int, float, url, email, and string types, marks
// non-empty keys as required, and adds the secret modifier for sensitive keys
// or detected credentials. Raw secret values are never emitted.
func GenSchema(env *model.EnvFile) string {
	if env == nil || len(env.Entries) == 0 {
		return ""
	}

	flaggedSecrets := detectSecretKeys(env)
	entries := deduplicateOrdered(env)

	var b strings.Builder
	for i, e := range entries {
		if i > 0 && e.Comment != "" {
			b.WriteByte('\n')
		}
		writeComment(&b, e.Comment)

		fieldType := inferType(e.Key, e.Value)
		isSecret := secrets.IsSensitiveKey(e.Key) || flaggedSecrets[e.Key]

		parts := []string{string(fieldType)}
		if e.Value != "" {
			parts = append(parts, "required")
		}
		if isSecret {
			parts = append(parts, "secret")
		}

		fmt.Fprintf(&b, "%s=%s\n", e.Key, strings.Join(parts, " "))
	}

	return b.String()
}

// GenSchemaFromRefs generates a starter .env.schema from environment variable
// references discovered in source code.
func GenSchemaFromRefs(refs []model.CodeRef) string {
	if len(refs) == 0 {
		return ""
	}
	keySet := make(map[string]struct{}, len(refs))
	for _, r := range refs {
		if r.Key != "" {
			keySet[r.Key] = struct{}{}
		}
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	for _, k := range keys {
		parts := []string{string(inferTypeFromKeyOnly(k)), "required"}
		if secrets.IsSensitiveKey(k) {
			parts = append(parts, "secret")
		}
		fmt.Fprintf(&b, "%s=%s\n", k, strings.Join(parts, " "))
	}
	return b.String()
}

func detectSecretKeys(env *model.EnvFile) map[string]bool {
	out := make(map[string]bool)
	for _, f := range secrets.ScanEnvFile(env) {
		if f.Key != "" {
			out[f.Key] = true
		}
	}
	return out
}

// deduplicateOrdered preserves first-seen key order while taking the final
// (last-write-wins) value and most informative comment for each key.
func deduplicateOrdered(env *model.EnvFile) []model.EnvEntry {
	seen := make(map[string]bool, len(env.Entries))
	result := make([]model.EnvEntry, 0, len(env.Entries))
	for _, e := range env.Entries {
		if seen[e.Key] {
			continue
		}
		seen[e.Key] = true
		if final, ok := env.Get(e.Key); ok {
			if final.Comment == "" && e.Comment != "" {
				final.Comment = e.Comment
			}
			result = append(result, final)
		} else {
			result = append(result, e)
		}
	}
	return result
}

func writeComment(b *strings.Builder, comment string) {
	if comment == "" {
		return
	}
	for _, line := range strings.Split(comment, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			b.WriteString(line)
		} else {
			b.WriteString("# ")
			b.WriteString(line)
		}
		b.WriteByte('\n')
	}
}

func placeholderForKey(key string) string {
	upper := strings.ToUpper(key)
	var b strings.Builder
	b.WriteString("YOUR_")
	for _, r := range upper {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	b.WriteString("_HERE")
	return b.String()
}

func formatEnvValue(v string) string {
	if v == "" {
		return ""
	}
	needsQuote := strings.ContainsAny(v, " \t\r\n#\"'") ||
		strings.TrimSpace(v) != v
	if !needsQuote {
		return v
	}
	escaped := strings.NewReplacer(
		`\`, `\\`,
		`"`, `\"`,
		"\n", `\n`,
		"\r", `\r`,
		"\t", `\t`,
	).Replace(v)
	return `"` + escaped + `"`
}

func inferType(key, val string) model.FieldType {
	val = strings.TrimSpace(val)
	if val == "" {
		return inferTypeFromKeyOnly(key)
	}

	// Port: key mentions PORT and value is integer in [1, 65535].
	if isPortKey(key) {
		if n, err := strconv.ParseInt(val, 10, 64); err == nil && n >= 1 && n <= 65535 {
			return model.TypePort
		}
	}

	// Bool: explicit boolean literals.
	lower := strings.ToLower(val)
	switch lower {
	case "true", "false", "yes", "no", "on", "off":
		return model.TypeBool
	}

	// Integer.
	if _, err := strconv.ParseInt(val, 10, 64); err == nil {
		return model.TypeInt
	}

	// Finite float.
	if f, err := strconv.ParseFloat(val, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
		return model.TypeFloat
	}

	// URL with scheme://host.
	if strings.Contains(val, "://") {
		if u, err := url.Parse(val); err == nil && u.Scheme != "" && u.Host != "" {
			return model.TypeURL
		}
	}

	// Bare email address.
	if strings.Contains(val, "@") && !strings.ContainsAny(val, " \t\r\n") {
		if addr, err := mail.ParseAddress(val); err == nil && addr.Address == val {
			parts := strings.SplitN(addr.Address, "@", 2)
			if len(parts) == 2 && strings.Contains(parts[1], ".") {
				return model.TypeEmail
			}
		}
	}

	return model.TypeString
}

func inferTypeFromKeyOnly(key string) model.FieldType {
	upper := strings.ToUpper(key)
	switch {
	case isPortKey(upper):
		return model.TypePort
	case strings.HasSuffix(upper, "_URL") || strings.HasSuffix(upper, "_URI") || strings.HasSuffix(upper, "_DSN"):
		return model.TypeURL
	case strings.HasSuffix(upper, "_EMAIL"):
		return model.TypeEmail
	default:
		return model.TypeString
	}
}

func isPortKey(key string) bool {
	upper := strings.ToUpper(key)
	return upper == "PORT" || strings.HasSuffix(upper, "_PORT") || strings.HasPrefix(upper, "PORT_")
}
