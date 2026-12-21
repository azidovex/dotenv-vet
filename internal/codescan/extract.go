package codescan

import (
	"bufio"
	"io"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/azidovex/dotenv-vet/internal/model"
)

// DetectLanguage returns the canonical language identifier for a file path,
// or "" if the file is not a supported source/config file.
func DetectLanguage(path string) string {
	base := filepath.Base(path)
	lowerBase := strings.ToLower(base)

	if lowerBase == "dockerfile" ||
		strings.HasPrefix(lowerBase, "dockerfile.") ||
		strings.HasSuffix(lowerBase, ".dockerfile") {
		return "dockerfile"
	}

	switch strings.ToLower(filepath.Ext(base)) {
	case ".go":
		return "go"
	case ".js", ".jsx", ".mjs", ".cjs":
		return "javascript"
	case ".ts", ".tsx":
		return "typescript"
	case ".py":
		return "python"
	case ".rs":
		return "rust"
	case ".yml", ".yaml":
		return "yaml"
	case ".rb":
		return "ruby"
	case ".sh", ".bash", ".zsh":
		return "shell"
	case ".php":
		return "php"
	case ".java":
		return "java"
	case ".kt":
		return "kotlin"
	default:
		return ""
	}
}

type langPattern struct {
	re *regexp.Regexp
	// keyGroup is the 1-based submatch index containing the env var name.
	keyGroup int
}

var (
	goPatterns = []langPattern{
		{regexp.MustCompile(`\bos\.(?:Getenv|LookupEnv)\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)`), 1},
		{regexp.MustCompile(`\bsyscall\.Getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)`), 1},
		{regexp.MustCompile(`\bviper\.Get[A-Za-z]*\s*\(\s*"([A-Z][A-Z0-9_]+)"\s*\)`), 1},
	}

	jsPatterns = []langPattern{
		{regexp.MustCompile(`\bprocess\.env\.([A-Za-z_][A-Za-z0-9_]*)\b`), 1},
		{regexp.MustCompile(`\bprocess\.env\[\s*["'\x60]([A-Za-z_][A-Za-z0-9_]*)["'\x60]\s*\]`), 1},
		{regexp.MustCompile(`\bimport\.meta\.env\.([A-Za-z_][A-Za-z0-9_]*)\b`), 1},
		{regexp.MustCompile(`\bimport\.meta\.env\[\s*["'\x60]([A-Za-z_][A-Za-z0-9_]*)["'\x60]\s*\]`), 1},
		{regexp.MustCompile(`\bDeno\.env\.get\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\)`), 1},
		{regexp.MustCompile(`\bBun\.env\.([A-Za-z_][A-Za-z0-9_]*)\b`), 1},
		{regexp.MustCompile(`\bBun\.env\[\s*["'\x60]([A-Za-z_][A-Za-z0-9_]*)["'\x60]\s*\]`), 1},
	}

	pyPatterns = []langPattern{
		{regexp.MustCompile(`\bos\.environ\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\]`), 1},
		{regexp.MustCompile(`\bos\.environ\.get\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']`), 1},
		{regexp.MustCompile(`\bos\.getenv\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']`), 1},
	}

	rustPatterns = []langPattern{
		{regexp.MustCompile(`\b(?:std::)?env::(?:var|var_os)\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)`), 1},
		{regexp.MustCompile(`\b(?:option_env|env)!\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"`), 1},
	}

	// Dockerfile patterns:
	//   ENV KEY=val [KEY2=val2 ...]  or  ENV KEY val
	//   ARG KEY[=default]
	//   ${KEY} / ${KEY:-default} / ${KEY-default}
	dockerEnvKeywordRe = regexp.MustCompile(`(?i)^\s*ENV\s+(.+)$`)
	dockerArgKeywordRe = regexp.MustCompile(`(?i)^\s*ARG\s+([A-Za-z_][A-Za-z0-9_]*)`)
	dockerKVRe         = regexp.MustCompile(`(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=`)
	dockerLegacyEnvRe  = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s+`)
	braceVarRe         = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?:[:?+-][^}]*)?\}`)

	// YAML patterns:
	//   ${KEY}, ${KEY:-default}, ${KEY-default}, ${KEY:?msg}
	//   $KEY (uppercase identifiers of length >= 2 to avoid $ref, $schema, $1)
	yamlBareVarRe = regexp.MustCompile(`(?:^|[^$\\])\$([A-Z][A-Z0-9_]+)\b`)

	rubyPatterns = []langPattern{
		{regexp.MustCompile(`\bENV\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\]`), 1},
		{regexp.MustCompile(`\bENV\.fetch\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']`), 1},
	}

	shellBraceVarRe = regexp.MustCompile(`(?:^|[^\\])\$\{([A-Za-z_][A-Za-z0-9_]*)(?:[:?+-][^}]*)?\}`)

	phpPatterns = []langPattern{
		{regexp.MustCompile(`\bgetenv\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\)`), 1},
		{regexp.MustCompile(`\$_ENV\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\]`), 1},
		{regexp.MustCompile(`\$_SERVER\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\]`), 1},
	}

	jvmPatterns = []langPattern{
		{regexp.MustCompile(`\bSystem\.getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)`), 1},
	}
)

// ScanReader extracts environment variable references from a single file stream
// for the specified language.
func ScanReader(r io.Reader, relPath, lang string) ([]model.CodeRef, error) {
	if lang == "" {
		return nil, nil
	}

	sc := bufio.NewScanner(r)
	// Allow lines up to 1MB so minified/long lines don't abort scanning.
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var refs []model.CodeRef
	lineNum := 0
	for sc.Scan() {
		lineNum++
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		refs = append(refs, extractLine(line, trimmed, relPath, lang, lineNum)...)
	}
	if err := sc.Err(); err != nil {
		return refs, err
	}
	return refs, nil
}

func extractLine(line, trimmed, relPath, lang string, lineNum int) []model.CodeRef {
	switch lang {
	case "go":
		if strings.HasPrefix(trimmed, "//") {
			return nil
		}
		return matchPatterns(line, relPath, lang, lineNum, goPatterns)
	case "javascript", "typescript":
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") {
			return nil
		}
		return matchPatterns(line, relPath, lang, lineNum, jsPatterns)
	case "python":
		if strings.HasPrefix(trimmed, "#") {
			return nil
		}
		return matchPatterns(line, relPath, lang, lineNum, pyPatterns)
	case "rust":
		if strings.HasPrefix(trimmed, "//") {
			return nil
		}
		return matchPatterns(line, relPath, lang, lineNum, rustPatterns)
	case "dockerfile":
		if strings.HasPrefix(trimmed, "#") {
			return nil
		}
		return extractDockerfileLine(line, relPath, lineNum)
	case "yaml":
		if strings.HasPrefix(trimmed, "#") {
			return nil
		}
		return extractYAMLLine(line, relPath, lineNum)
	case "ruby":
		if strings.HasPrefix(trimmed, "#") {
			return nil
		}
		return matchPatterns(line, relPath, lang, lineNum, rubyPatterns)
	case "shell":
		if strings.HasPrefix(trimmed, "#") {
			return nil
		}
		return extractShellLine(line, relPath, lineNum)
	case "php":
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "/*") {
			return nil
		}
		return matchPatterns(line, relPath, lang, lineNum, phpPatterns)
	case "java", "kotlin":
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "/*") {
			return nil
		}
		return matchPatterns(line, relPath, lang, lineNum, jvmPatterns)
	default:
		return nil
	}
}

func matchPatterns(line, relPath, lang string, lineNum int, patterns []langPattern) []model.CodeRef {
	var out []model.CodeRef
	seen := make(map[string]struct{})
	for _, p := range patterns {
		matches := p.re.FindAllStringSubmatch(line, -1)
		for _, m := range matches {
			if len(m) <= p.keyGroup {
				continue
			}
			key := m[p.keyGroup]
			expr := strings.TrimSpace(m[0])
			dedupKey := key + "\x00" + expr
			if _, exists := seen[dedupKey]; exists {
				continue
			}
			seen[dedupKey] = struct{}{}
			out = append(out, model.CodeRef{
				Key:      key,
				File:     relPath,
				Line:     lineNum,
				Language: lang,
				Expr:     expr,
			})
		}
	}
	return out
}

func extractDockerfileLine(line, relPath string, lineNum int) []model.CodeRef {
	var out []model.CodeRef
	seen := make(map[string]struct{})
	add := func(key, expr string) {
		if key == "" {
			return
		}
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, model.CodeRef{
			Key:      key,
			File:     relPath,
			Line:     lineNum,
			Language: "dockerfile",
			Expr:     strings.TrimSpace(expr),
		})
	}

	if m := dockerArgKeywordRe.FindStringSubmatch(line); len(m) > 1 {
		add(m[1], m[0])
	}

	if m := dockerEnvKeywordRe.FindStringSubmatch(line); len(m) > 1 {
		rest := m[1]
		kvMatches := dockerKVRe.FindAllStringSubmatch(rest, -1)
		if len(kvMatches) > 0 {
			for _, kv := range kvMatches {
				add(kv[1], "ENV "+kv[1])
			}
		} else if lm := dockerLegacyEnvRe.FindStringSubmatch(rest); len(lm) > 1 {
			add(lm[1], "ENV "+lm[1])
		}
	}

	for _, m := range braceVarRe.FindAllStringSubmatch(line, -1) {
		if len(m) > 1 {
			add(m[1], m[0])
		}
	}

	return out
}

func extractYAMLLine(line, relPath string, lineNum int) []model.CodeRef {
	// Strip inline YAML comments (outside quotes, simple heuristic: " #").
	if idx := strings.Index(line, " #"); idx >= 0 {
		line = line[:idx]
	}

	var out []model.CodeRef
	seen := make(map[string]struct{})
	add := func(key, expr string) {
		if key == "" {
			return
		}
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, model.CodeRef{
			Key:      key,
			File:     relPath,
			Line:     lineNum,
			Language: "yaml",
			Expr:     strings.TrimSpace(expr),
		})
	}

	for _, m := range braceVarRe.FindAllStringSubmatch(line, -1) {
		if len(m) > 1 {
			add(m[1], m[0])
		}
	}

	for _, m := range yamlBareVarRe.FindAllStringSubmatch(line, -1) {
		if len(m) > 1 {
			add(m[1], "$"+m[1])
		}
	}

	return out
}

func extractShellLine(line, relPath string, lineNum int) []model.CodeRef {
	if idx := strings.Index(line, " #"); idx >= 0 {
		line = line[:idx]
	}

	var out []model.CodeRef
	seen := make(map[string]struct{})
	add := func(key, expr string) {
		if key == "" {
			return
		}
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, model.CodeRef{
			Key:      key,
			File:     relPath,
			Line:     lineNum,
			Language: "shell",
			Expr:     strings.TrimSpace(expr),
		})
	}

	for _, m := range shellBraceVarRe.FindAllStringSubmatch(line, -1) {
		if len(m) > 1 {
			expr := m[0]
			if idx := strings.Index(expr, "$"); idx > 0 {
				expr = expr[idx:]
			}
			add(m[1], expr)
		}
	}

	for _, m := range yamlBareVarRe.FindAllStringSubmatch(line, -1) {
		if len(m) > 1 {
			add(m[1], "$"+m[1])
		}
	}

	return out
}
