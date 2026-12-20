package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
		}
	}
	return cfg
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
