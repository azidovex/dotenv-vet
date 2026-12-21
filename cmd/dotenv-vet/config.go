package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/azidovex/dotenv-vet/internal/secrets"
)

const configFileName = ".dotenv-vet.toml"

// fileConfig holds optional defaults loaded from .dotenv-vet.toml.
type fileConfig struct {
	Env       string
	HasEnv    bool
	Schema    string
	HasSchema bool
	Strict    bool
	HasStrict bool
	Format    string
	HasFormat bool

	// AllowlistKeys and AllowlistPaths come from allowlist_keys / allowlist_paths.
	AllowlistKeys  []string
	AllowlistPaths []string
	// CustomPatterns holds raw RE2 expressions from custom_patterns.
	CustomPatterns []string
	// Err is a configuration error (for example an unterminated array).
	Err error
}

// loadConfig loads .dotenv-vet.toml from dir if it exists. Missing or
// unreadable config files return a zero fileConfig so CLI defaults apply.
func loadConfig(dir string) fileConfig {
	path := filepath.Join(dir, configFileName)
	f, err := os.Open(path)
	if err != nil {
		return fileConfig{}
	}
	defer f.Close()

	var cfg fileConfig
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		rawVal := stripTOMLInlineComment(strings.TrimSpace(line[eq+1:]))

		switch key {
		case "env":
			if v, ok := parseTOMLString(rawVal); ok {
				cfg.Env = v
				cfg.HasEnv = true
			}
		case "schema":
			if v, ok := parseTOMLString(rawVal); ok {
				cfg.Schema = v
				cfg.HasSchema = true
			}
		case "format":
			if v, ok := parseTOMLString(rawVal); ok {
				cfg.Format = v
				cfg.HasFormat = true
			}
		case "strict":
			if b, err := strconv.ParseBool(strings.ToLower(rawVal)); err == nil {
				cfg.Strict = b
				cfg.HasStrict = true
			}
		case "allowlist_keys", "allowlist_paths", "custom_patterns":
			arr := rawVal
			for strings.HasPrefix(strings.TrimSpace(arr), "[") && !arrayClosed(arr) && scanner.Scan() {
				arr += "\n" + scanner.Text()
			}
			items, ok := parseTOMLStringArray(arr)
			if !ok {
				if cfg.Err == nil {
					cfg.Err = fmt.Errorf("%s: %s must be an array of strings", configFileName, key)
				}
				continue
			}
			switch key {
			case "allowlist_keys":
				cfg.AllowlistKeys = items
			case "allowlist_paths":
				cfg.AllowlistPaths = items
			case "custom_patterns":
				cfg.CustomPatterns = items
			}
		}
	}
	return cfg
}

// arrayClosed reports whether a TOML array literal has its closing bracket
// outside of quoted strings.
func arrayClosed(s string) bool {
	inDouble, inSingle, escaped := false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case escaped:
			escaped = false
		case c == '\\' && inDouble:
			escaped = true
		case c == '"' && !inSingle:
			inDouble = !inDouble
		case c == '\'' && !inDouble:
			inSingle = !inSingle
		case c == ']' && !inDouble && !inSingle:
			return true
		}
	}
	return false
}

// parseTOMLStringArray parses ["a", 'b', ...] possibly across lines, with an
// optional trailing comma and # comments.
func parseTOMLStringArray(s string) ([]string, bool) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "[") {
		return nil, false
	}
	var items []string
	i := 1
	for {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r' || s[i] == ',') {
			i++
		}
		if i >= len(s) {
			return nil, false
		}
		if s[i] == '#' {
			for i < len(s) && s[i] != '\n' {
				i++
			}
			continue
		}
		if s[i] == ']' {
			return items, true
		}
		q := s[i]
		if q != '"' && q != '\'' {
			return nil, false
		}
		j := i + 1
		for j < len(s) && s[j] != q {
			if q == '"' && s[j] == '\\' {
				j++
			}
			j++
		}
		if j >= len(s) {
			return nil, false
		}
		v, ok := parseTOMLString(s[i : j+1])
		if !ok {
			return nil, false
		}
		items = append(items, v)
		i = j + 1
	}
}

func stripTOMLInlineComment(s string) string {
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inDouble {
			escaped = true
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '#' && !inDouble && !inSingle {
			return strings.TrimSpace(s[:i])
		}
	}
	return strings.TrimSpace(s)
}

func parseTOMLString(s string) (string, bool) {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if unq, err := strconv.Unquote(s); err == nil {
			return unq, true
		}
		return s[1 : len(s)-1], true
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1], true
	}
	if s != "" {
		return s, true
	}
	return "", false
}

// secretOptions turns the secrets-related config keys into scanner options.
// It returns an error for config errors and invalid custom regexes.
func (cfg fileConfig) secretOptions() (secrets.Options, error) {
	if cfg.Err != nil {
		return secrets.Options{}, cfg.Err
	}
	pats, err := secrets.CompileCustomPatterns(cfg.CustomPatterns)
	if err != nil {
		return secrets.Options{}, fmt.Errorf("%s: %w", configFileName, err)
	}
	return secrets.Options{
		CustomPatterns: pats,
		AllowlistKeys:  cfg.AllowlistKeys,
		AllowlistPaths: cfg.AllowlistPaths,
	}, nil
}
