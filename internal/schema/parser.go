// Package schema parses .env.schema files and validates parsed .env files
// against typed rules, constraints, and redaction invariants.
package schema

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/azidovex/dotenv-vet/internal/model"
)

// MaxFileSize is the maximum allowed size (10 MB) for a .env.schema file read
// via ParseFile or Parse to prevent excessive memory consumption.
const MaxFileSize = 10 * 1024 * 1024

// ParseFile reads and parses a .env.schema file from disk.
// Returns an error if the file exceeds MaxFileSize (10 MB).
func ParseFile(path string) (*model.Schema, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > MaxFileSize {
		return nil, fmt.Errorf("schema file %q exceeds maximum allowed size of %d bytes (%d bytes)", path, MaxFileSize, info.Size())
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Parse(f, path)
}

// Parse reads bytes from r (up to MaxFileSize) and parses them as a .env.schema file.
func Parse(r io.Reader, filename string) (*model.Schema, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("schema input %q exceeds maximum allowed size of %d bytes", filename, MaxFileSize)
	}
	return ParseBytes(data, filename)
}

// ParseBytes parses raw .env.schema bytes. Syntax errors are recorded in
// Schema.Errors rather than returned as a non-nil error so all diagnostics
// can be inspected together.
func ParseBytes(data []byte, filename string) (*model.Schema, error) {
	// Strip UTF-8 BOM if present.
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	src := strings.ReplaceAll(string(data), "\r\n", "\n")
	src = strings.ReplaceAll(src, "\r", "\n")

	s := &model.Schema{
		Path:  filename,
		Rules: make(map[string]model.FieldRule),
	}

	lines := strings.Split(src, "\n")
	var pendingComments []string

	for i, rawLine := range lines {
		lineNum := i + 1
		trimmed := strings.TrimSpace(rawLine)

		if trimmed == "" {
			pendingComments = nil
			continue
		}

		if strings.HasPrefix(trimmed, "#") {
			pendingComments = append(pendingComments, strings.TrimSpace(strings.TrimPrefix(trimmed, "#")))
			continue
		}

		rule, errs := parseRuleLine(rawLine, lineNum, filename, pendingComments)
		pendingComments = nil

		if len(errs) > 0 {
			s.Errors = append(s.Errors, errs...)
			continue
		}

		if prev, exists := s.Rules[rule.Key]; exists {
			s.Errors = append(s.Errors, model.ParseError{
				File:    filename,
				Line:    lineNum,
				Column:  1,
				Message: fmt.Sprintf("duplicate schema rule for key %q (previously defined on line %d)", rule.Key, prev.Line),
			})
		} else {
			s.Order = append(s.Order, rule.Key)
		}
		s.Rules[rule.Key] = rule
	}

	return s, nil
}

func parseRuleLine(line string, lineNum int, filename string, pendingComments []string) (model.FieldRule, []model.ParseError) {
	eqIdx := strings.IndexByte(line, '=')
	if eqIdx < 0 {
		return model.FieldRule{}, []model.ParseError{{
			File:    filename,
			Line:    lineNum,
			Column:  1,
			Message: "missing '=' in schema rule",
		}}
	}

	key := strings.TrimSpace(line[:eqIdx])
	if key == "" {
		return model.FieldRule{}, []model.ParseError{{
			File:    filename,
			Line:    lineNum,
			Column:  1,
			Message: "empty key before '=' in schema rule",
		}}
	}
	if !isValidSchemaKey(key) {
		col := strings.Index(line, key) + 1
		return model.FieldRule{}, []model.ParseError{{
			File:    filename,
			Line:    lineNum,
			Column:  col,
			Message: fmt.Sprintf("invalid key %q in schema rule", key),
		}}
	}

	rhs := line[eqIdx+1:]
	rhsStartCol := eqIdx + 2 // 1-based column immediately after '='

	tokens, inlineComment, tokErrs := tokenizeRHS(rhs, lineNum, rhsStartCol, filename)
	if len(tokErrs) > 0 {
		return model.FieldRule{}, tokErrs
	}
	if len(tokens) == 0 {
		return model.FieldRule{}, []model.ParseError{{
			File:    filename,
			Line:    lineNum,
			Column:  rhsStartCol,
			Message: fmt.Sprintf("missing type specification for key %q", key),
		}}
	}

	rule := model.FieldRule{
		Key:  key,
		Line: lineNum,
	}

	var errs []model.ParseError

	// First token must be the type specification.
	typeTok := tokens[0]
	if err := parseTypeSpec(&rule, typeTok.text); err != nil {
		errs = append(errs, model.ParseError{
			File:    filename,
			Line:    lineNum,
			Column:  typeTok.col,
			Message: err.Error(),
		})
	}

	// Remaining tokens are modifiers.
	for _, tok := range tokens[1:] {
		if err := parseModifier(&rule, tok.text); err != nil {
			errs = append(errs, model.ParseError{
				File:    filename,
				Line:    lineNum,
				Column:  tok.col,
				Message: err.Error(),
			})
		}
	}

	if rule.Min != nil && rule.Max != nil && *rule.Min > *rule.Max {
		errs = append(errs, model.ParseError{
			File:    filename,
			Line:    lineNum,
			Column:  rhsStartCol,
			Message: fmt.Sprintf("min (%g) cannot be greater than max (%g) for key %q", *rule.Min, *rule.Max, key),
		})
	}

	var descParts []string
	for _, c := range pendingComments {
		if c != "" {
			descParts = append(descParts, c)
		}
	}
	if inlineComment != "" {
		descParts = append(descParts, inlineComment)
	}
	rule.Description = strings.Join(descParts, "\n")

	if len(errs) > 0 {
		return model.FieldRule{}, errs
	}
	return rule, nil
}

type rhsToken struct {
	text string
	col  int
}

// tokenizeRHS splits the right-hand side of a schema rule into whitespace-
// delimited tokens while keeping parenthesized arguments (e.g. enum(...),
// regex(...), default(...)) intact even when they contain spaces, nested
// parentheses, or '#' characters.
func tokenizeRHS(rhs string, lineNum, baseCol int, filename string) ([]rhsToken, string, []model.ParseError) {
	var tokens []rhsToken
	var inlineComment string
	n := len(rhs)
	i := 0

	for i < n {
		// Skip spaces/tabs.
		for i < n && (rhs[i] == ' ' || rhs[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}

		// Inline comment outside parentheses.
		if rhs[i] == '#' {
			inlineComment = strings.TrimSpace(rhs[i+1:])
			break
		}

		tokStart := i
		tokCol := baseCol + i
		parenDepth := 0

		for i < n {
			ch := rhs[i]
			if parenDepth == 0 && (ch == ' ' || ch == '\t' || ch == '#') {
				break
			}
			if ch == '\\' && parenDepth > 0 && i+1 < n {
				i += 2
				continue
			}
			if ch == '(' {
				parenDepth++
			} else if ch == ')' {
				if parenDepth > 0 {
					parenDepth--
				} else {
					return nil, "", []model.ParseError{{
						File:    filename,
						Line:    lineNum,
						Column:  baseCol + i,
						Message: "unexpected ')' in schema rule",
					}}
				}
			}
			i++
		}

		if parenDepth != 0 {
			return nil, "", []model.ParseError{{
				File:    filename,
				Line:    lineNum,
				Column:  tokCol,
				Message: fmt.Sprintf("unterminated '(' in %q", rhs[tokStart:i]),
			}}
		}

		tokens = append(tokens, rhsToken{
			text: rhs[tokStart:i],
			col:  tokCol,
		})
	}

	return tokens, inlineComment, nil
}

func parseTypeSpec(rule *model.FieldRule, tok string) error {
	switch {
	case strings.HasPrefix(tok, "enum(") && strings.HasSuffix(tok, ")"):
		inner := tok[len("enum(") : len(tok)-1]
		rawItems := strings.Split(inner, ",")
		var vals []string
		for _, item := range rawItems {
			v := strings.TrimSpace(item)
			if v != "" {
				vals = append(vals, v)
			}
		}
		if len(vals) == 0 {
			return fmt.Errorf("enum() requires at least one value")
		}
		rule.Type = model.TypeEnum
		rule.EnumValues = vals
		return nil

	case strings.HasPrefix(tok, "regex(") && strings.HasSuffix(tok, ")"):
		pattern := tok[len("regex(") : len(tok)-1]
		if pattern == "" {
			return fmt.Errorf("regex() requires a non-empty pattern")
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return fmt.Errorf("invalid regex pattern %q: %v", pattern, err)
		}
		rule.Type = model.TypeRegex
		rule.Pattern = pattern
		return nil

	default:
		ft := model.FieldType(tok)
		if !ft.IsValid() || ft == model.TypeEnum || ft == model.TypeRegex {
			return fmt.Errorf("unknown field type %q", tok)
		}
		rule.Type = ft
		return nil
	}
}

func parseModifier(rule *model.FieldRule, tok string) error {
	switch {
	case tok == "required":
		rule.Required = true
		return nil
	case tok == "secret":
		rule.Secret = true
		return nil
	case strings.HasPrefix(tok, "default(") && strings.HasSuffix(tok, ")"):
		rule.HasDefault = true
		rule.Default = tok[len("default(") : len(tok)-1]
		return nil
	case strings.HasPrefix(tok, "min="):
		raw := strings.TrimPrefix(tok, "min=")
		v, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("invalid min value %q", raw)
		}
		rule.Min = &v
		return nil
	case strings.HasPrefix(tok, "max="):
		raw := strings.TrimPrefix(tok, "max=")
		v, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("invalid max value %q", raw)
		}
		rule.Max = &v
		return nil
	default:
		return fmt.Errorf("unknown schema modifier %q", tok)
	}
}

func isValidSchemaKey(k string) bool {
	if len(k) == 0 {
		return false
	}
	c0 := k[0]
	if !((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z') || c0 == '_') {
		return false
	}
	for i := 1; i < len(k); i++ {
		c := k[i]
		valid := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'
		if !valid {
			return false
		}
	}
	return true
}
