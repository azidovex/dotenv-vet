package codescan

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type gitignoreRule struct {
	baseDir  string // slash-separated relative dir from root ("" for root)
	negated  bool
	dirOnly  bool
	anchored bool
	re       *regexp.Regexp
}

// gitignoreMatcher evaluates nested .gitignore rules in order.
type gitignoreMatcher struct {
	rules []gitignoreRule
}

func newGitignoreMatcher() *gitignoreMatcher {
	return &gitignoreMatcher{}
}

// loadFile parses a .gitignore file located at baseDir (relative slash path
// from the scan root, "" for the root directory) and appends its rules.
func (m *gitignoreMatcher) loadFile(path, baseDir string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	baseDir = filepath.ToSlash(baseDir)
	if baseDir == "." {
		baseDir = ""
	}

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if r, ok := parseGitignoreLine(line, baseDir); ok {
			m.rules = append(m.rules, r)
		}
	}
	return sc.Err()
}

func parseGitignoreLine(line, baseDir string) (gitignoreRule, bool) {
	// Trim trailing unescaped spaces.
	line = trimTrailingSpaces(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return gitignoreRule{}, false
	}

	var r gitignoreRule
	r.baseDir = baseDir

	if strings.HasPrefix(line, "!") {
		r.negated = true
		line = line[1:]
	} else if strings.HasPrefix(line, `\#`) || strings.HasPrefix(line, `\!`) {
		line = line[1:]
	}

	if line == "" {
		return gitignoreRule{}, false
	}

	if strings.HasSuffix(line, "/") {
		r.dirOnly = true
		line = strings.TrimSuffix(line, "/")
	}
	if line == "" {
		return gitignoreRule{}, false
	}

	if strings.HasPrefix(line, "/") {
		r.anchored = true
		line = strings.TrimPrefix(line, "/")
	} else if strings.Contains(line, "/") {
		r.anchored = true
	}

	re, err := globToRegexp(line, r.anchored)
	if err != nil {
		return gitignoreRule{}, false
	}
	r.re = re
	return r, true
}

func trimTrailingSpaces(s string) string {
	end := len(s)
	for end > 0 && s[end-1] == ' ' {
		if end >= 2 && s[end-2] == '\\' {
			// Escaped space: keep the space, drop the backslash.
			return s[:end-2] + " "
		}
		end--
	}
	return s[:end]
}

// globToRegexp translates a gitignore pattern into a compiled RE2 regexp.
func globToRegexp(pattern string, anchored bool) (*regexp.Regexp, error) {
	var b strings.Builder
	if anchored {
		b.WriteString("^")
	} else {
		b.WriteString("(^|/)")
	}

	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch c {
		case '*':
			if i+1 < len(pattern) && pattern[i+1] == '*' {
				// Double star "**"
				if i+2 < len(pattern) && pattern[i+2] == '/' {
					// "**/": matches zero or more directories
					b.WriteString("(.*/)?")
					i += 2
				} else {
					b.WriteString(".*")
					i++
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		case '[':
			// Character class: copy until closing ']'.
			j := i + 1
			if j < len(pattern) && (pattern[j] == '!' || pattern[j] == '^') {
				j++
			}
			if j < len(pattern) && pattern[j] == ']' {
				j++
			}
			for j < len(pattern) && pattern[j] != ']' {
				j++
			}
			if j >= len(pattern) {
				b.WriteString(`\[`)
			} else {
				cls := pattern[i+1 : j]
				if strings.HasPrefix(cls, "!") {
					cls = "^" + cls[1:]
				}
				b.WriteByte('[')
				b.WriteString(cls)
				b.WriteByte(']')
				i = j
			}
		case '\\':
			if i+1 < len(pattern) {
				i++
				b.WriteString(regexp.QuoteMeta(string(pattern[i])))
			} else {
				b.WriteString(`\\`)
			}
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}

	b.WriteString("$")
	return regexp.Compile(b.String())
}

// Match reports whether relPath (slash-separated, relative to scan root) is
// ignored by the loaded .gitignore rules.
func (m *gitignoreMatcher) Match(relPath string, isDir bool) bool {
	if m == nil || len(m.rules) == 0 {
		return false
	}
	relPath = filepath.ToSlash(strings.TrimPrefix(relPath, "./"))
	ignored := false

	for _, r := range m.rules {
		if r.dirOnly && !isDir {
			continue
		}
		target := relPath
		if r.baseDir != "" {
			prefix := r.baseDir + "/"
			if !strings.HasPrefix(relPath, prefix) {
				continue
			}
			target = strings.TrimPrefix(relPath, prefix)
		}
		if r.re.MatchString(target) {
			ignored = !r.negated
		}
	}
	return ignored
}
