// Package dotenv implements a line- and column-aware .env file parser with
// support for UTF-8 BOM, CRLF/LF line endings, comments, export prefixes,
// single/double/backtick quotes, multiline values, escape sequences,
// variable interpolation with cycle detection, and duplicate key tracking.
package dotenv

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/azidovex/dotenv-vet/internal/model"
)

const (
	// RuleParseSyntax is the rule ID for .env syntax and interpolation errors.
	RuleParseSyntax = "ENV001"
	// RuleParseDuplicate is the rule ID for duplicate keys in a .env file.
	RuleParseDuplicate = "ENV002"

	// MaxFileSize is the maximum allowed size (10 MB) for a .env file read via
	// ParseFile or Parse to prevent excessive memory consumption.
	MaxFileSize = 10 * 1024 * 1024

	maxInterpolationDepth = 32
)

// Options configures optional behaviors of the .env parser.
type Options struct {
	// LookupEnv provides an optional fallback lookup (e.g., os.LookupEnv) for
	// variables referenced in ${VAR} / $VAR interpolations that are not defined
	// in the .env file itself. When nil, only entries in the file are used.
	LookupEnv func(key string) (string, bool)

	// NoInterpolate disables ${VAR} and $VAR variable expansion when true.
	NoInterpolate bool
}

// ParseFile reads and parses a .env file from disk using default options.
func ParseFile(path string) (*model.EnvFile, error) {
	return ParseFileWithOptions(path, Options{})
}

// ParseFileWithOptions reads and parses a .env file from disk with custom options.
// Returns an error if the file exceeds MaxFileSize (10 MB).
func ParseFileWithOptions(path string, opts Options) (*model.EnvFile, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > MaxFileSize {
		return nil, fmt.Errorf("dotenv file %q exceeds maximum allowed size of %d bytes (%d bytes)", path, MaxFileSize, info.Size())
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseWithOptions(f, path, opts)
}

// Parse reads all bytes from r and parses them as a .env file using default options.
func Parse(r io.Reader, filename string) (*model.EnvFile, error) {
	return ParseWithOptions(r, filename, Options{})
}

// ParseWithOptions reads bytes from r (up to MaxFileSize) and parses them with custom options.
func ParseWithOptions(r io.Reader, filename string, opts Options) (*model.EnvFile, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("dotenv input %q exceeds maximum allowed size of %d bytes", filename, MaxFileSize)
	}
	return ParseBytesWithOptions(data, filename, opts)
}

// ParseBytes parses raw .env bytes using default options.
func ParseBytes(data []byte, filename string) (*model.EnvFile, error) {
	return ParseBytesWithOptions(data, filename, Options{})
}

// ParseBytesWithOptions parses raw .env bytes with custom options.
// Syntax and interpolation errors are recorded in EnvFile.Errors rather than
// returned as a non-nil error so callers can inspect all diagnostics.
func ParseBytesWithOptions(data []byte, filename string, opts Options) (*model.EnvFile, error) {
	// Strip UTF-8 BOM if present at byte offset 0.
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	// Normalize CRLF and standalone CR to LF while preserving 1-based line numbers.
	normalized := normalizeNewlines(string(data))

	p := &parser{
		src:      normalized,
		filename: filename,
		opts:     opts,
		line:     1,
		col:      1,
		env: &model.EnvFile{
			Path:       filename,
			Entries:    []model.EnvEntry{},
			ByKey:      make(map[string]model.EnvEntry),
			Duplicates: make(map[string][]int),
		},
	}

	p.parseAll()
	p.finalize()
	return p.env, nil
}

// ParseFindings converts syntax errors and duplicate key records on an EnvFile
// into model.Finding diagnostics.
func ParseFindings(env *model.EnvFile) []model.Finding {
	if env == nil {
		return nil
	}
	var findings []model.Finding

	for _, pe := range env.Errors {
		file := pe.File
		if file == "" {
			file = env.Path
		}
		findings = append(findings, model.Finding{
			RuleID:   RuleParseSyntax,
			Severity: model.SeverityError,
			Category: model.CategoryParse,
			Message:  pe.Message,
			Location: model.Location{
				File:   file,
				Line:   pe.Line,
				Column: pe.Column,
			},
			Hint: "Fix the syntax error in the .env file.",
		})
	}

	if len(env.Duplicates) > 0 {
		dupKeys := make([]string, 0, len(env.Duplicates))
		for k := range env.Duplicates {
			dupKeys = append(dupKeys, k)
		}
		sort.Strings(dupKeys)
		for _, k := range dupKeys {
			lines := env.Duplicates[k]
			if len(lines) < 2 {
				continue
			}
			lineStrs := make([]string, len(lines))
			for i, ln := range lines {
				lineStrs[i] = fmt.Sprintf("%d", ln)
			}
			findings = append(findings, model.Finding{
				RuleID:   RuleParseDuplicate,
				Severity: model.SeverityWarning,
				Category: model.CategoryParse,
				Key:      k,
				Message:  fmt.Sprintf("duplicate key %q defined on lines %s (last definition wins)", k, strings.Join(lineStrs, ", ")),
				Location: model.Location{
					File: env.Path,
					Line: lines[len(lines)-1],
				},
				Hint: "Remove duplicate definitions so only one assignment remains.",
			})
		}
	}

	return findings
}

func normalizeNewlines(s string) string {
	if !strings.ContainsRune(s, '\r') {
		return s
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return s
}

type parsedItem struct {
	entry       model.EnvEntry
	needsInterp bool
	doubleQuote bool
}

type parser struct {
	src      string
	pos      int
	line     int
	col      int
	filename string
	opts     Options

	env   *model.EnvFile
	items []parsedItem
}

func (p *parser) eof() bool {
	return p.pos >= len(p.src)
}

func (p *parser) peek() byte {
	if p.pos >= len(p.src) {
		return 0
	}
	return p.src[p.pos]
}

func (p *parser) advance() byte {
	ch := p.src[p.pos]
	p.pos++
	if ch == '\n' {
		p.line++
		p.col = 1
	} else {
		p.col++
	}
	return ch
}

func (p *parser) skipHorizontalWS() {
	for !p.eof() {
		ch := p.peek()
		if ch == ' ' || ch == '\t' {
			p.advance()
		} else {
			break
		}
	}
}

func (p *parser) consumeRestOfLine() string {
	start := p.pos
	for !p.eof() && p.peek() != '\n' {
		p.advance()
	}
	text := p.src[start:p.pos]
	if !p.eof() && p.peek() == '\n' {
		p.advance()
	}
	return text
}

func (p *parser) addError(line, col int, msg string) {
	p.env.Errors = append(p.env.Errors, model.ParseError{
		File:    p.filename,
		Line:    line,
		Column:  col,
		Message: msg,
	})
}

func (p *parser) parseAll() {
	var pendingComments []string

	for !p.eof() {
		p.skipHorizontalWS()
		if p.eof() {
			break
		}

		// Blank line resets pending comment block.
		if p.peek() == '\n' {
			p.advance()
			pendingComments = nil
			continue
		}

		// Full-line comment.
		if p.peek() == '#' {
			p.advance() // consume '#'
			commentText := strings.TrimSpace(p.consumeRestOfLine())
			pendingComments = append(pendingComments, commentText)
			continue
		}

		// Assignment line.
		item, ok := p.parseAssignment(pendingComments)
		pendingComments = nil
		if ok {
			p.items = append(p.items, item)
		}
	}
}

func (p *parser) parseAssignment(pendingComments []string) (parsedItem, bool) {
	lineStart := p.line
	colStart := p.col

	exported := false
	// Check for optional "export" prefix followed by horizontal whitespace.
	if strings.HasPrefix(p.src[p.pos:], "export") {
		nextIdx := p.pos + len("export")
		if nextIdx < len(p.src) && (p.src[nextIdx] == ' ' || p.src[nextIdx] == '\t') {
			for i := 0; i < len("export"); i++ {
				p.advance()
			}
			p.skipHorizontalWS()
			exported = true
		}
	}

	keyLine := p.line
	keyCol := p.col
	keyStart := p.pos

	// Scan up to '=' or '\n' to separate key from value.
	for !p.eof() && p.peek() != '=' && p.peek() != '\n' {
		p.advance()
	}

	if p.eof() || p.peek() == '\n' {
		if !p.eof() {
			p.advance()
		}
		p.addError(lineStart, colStart, "missing '=' in assignment")
		return parsedItem{}, false
	}

	rawKey := p.src[keyStart:p.pos]
	key := strings.TrimRight(rawKey, " \t")

	// Consume '='.
	p.advance()

	if key == "" {
		p.consumeRestOfLine()
		p.addError(keyLine, keyCol, "empty key before '='")
		return parsedItem{}, false
	}
	if !isValidKey(key) {
		p.consumeRestOfLine()
		p.addError(keyLine, keyCol, fmt.Sprintf("invalid key %q", key))
		return parsedItem{}, false
	}

	// Skip horizontal whitespace immediately after '='.
	p.skipHorizontalWS()

	var (
		rawVal        string
		quoteStyle    model.QuoteStyle
		inlineComment string
		needsInterp   bool
		doubleQuote   bool
	)

	if p.eof() || p.peek() == '\n' {
		quoteStyle = model.QuoteNone
		rawVal = ""
		if !p.eof() {
			p.advance()
		}
	} else {
		switch p.peek() {
		case '\'':
			quoteStyle = model.QuoteSingle
			var ok bool
			rawVal, inlineComment, ok = p.parseLiteralQuoted('\'', "single-quoted")
			if !ok {
				return parsedItem{}, false
			}
		case '`':
			quoteStyle = model.QuoteBacktick
			var ok bool
			rawVal, inlineComment, ok = p.parseLiteralQuoted('`', "backtick-quoted")
			if !ok {
				return parsedItem{}, false
			}
		case '"':
			quoteStyle = model.QuoteDouble
			doubleQuote = true
			needsInterp = true
			var ok bool
			rawVal, inlineComment, ok = p.parseDoubleQuoted()
			if !ok {
				return parsedItem{}, false
			}
		default:
			quoteStyle = model.QuoteNone
			needsInterp = true
			rawVal, inlineComment = p.parseUnquoted()
		}
	}

	comment := joinComments(pendingComments, inlineComment)

	entry := model.EnvEntry{
		Key:        key,
		Value:      rawVal,
		RawValue:   rawVal,
		Line:       keyLine,
		Column:     keyCol,
		Exported:   exported,
		QuoteStyle: quoteStyle,
		Comment:    comment,
	}

	return parsedItem{
		entry:       entry,
		needsInterp: needsInterp,
		doubleQuote: doubleQuote,
	}, true
}

func (p *parser) parseLiteralQuoted(quote byte, label string) (string, string, bool) {
	startLine, startCol := p.line, p.col
	p.advance() // consume opening quote

	contentStart := p.pos
	for !p.eof() && p.peek() != quote {
		p.advance()
	}

	if p.eof() {
		p.addError(startLine, startCol, fmt.Sprintf("unterminated %s value", label))
		return "", "", false
	}

	val := p.src[contentStart:p.pos]
	p.advance() // consume closing quote

	inlineComment := p.parseTrailingComment(label)
	return val, inlineComment, true
}

func (p *parser) parseDoubleQuoted() (string, string, bool) {
	startLine, startCol := p.line, p.col
	p.advance() // consume opening '"'

	contentStart := p.pos
	for !p.eof() {
		ch := p.peek()
		if ch == '\\' {
			p.advance()
			if !p.eof() {
				p.advance()
			}
			continue
		}
		if ch == '"' {
			val := p.src[contentStart:p.pos]
			p.advance() // consume closing '"'
			inlineComment := p.parseTrailingComment("double-quoted")
			return val, inlineComment, true
		}
		p.advance()
	}

	p.addError(startLine, startCol, "unterminated double-quoted value")
	return "", "", false
}

func (p *parser) parseTrailingComment(label string) string {
	p.skipHorizontalWS()
	if p.eof() {
		return ""
	}
	if p.peek() == '\n' {
		p.advance()
		return ""
	}
	if p.peek() == '#' {
		p.advance()
		return strings.TrimSpace(p.consumeRestOfLine())
	}
	errLine, errCol := p.line, p.col
	p.consumeRestOfLine()
	p.addError(errLine, errCol, fmt.Sprintf("unexpected characters after closing %s value", label))
	return ""
}

func (p *parser) parseUnquoted() (string, string) {
	lineStart := p.pos
	commentPos := -1

	// Scan to end of line, noting the first '#' preceded by horizontal whitespace.
	// Note: if the value begins directly with '#' right after "= ", the '='
	// skipHorizontalWS already consumed the whitespace before '#'; treat a
	// leading '#' after whitespace as a comment as well.
	hasPrecedingWS := p.pos > 0 && (p.src[p.pos-1] == ' ' || p.src[p.pos-1] == '\t')

	for !p.eof() && p.peek() != '\n' {
		ch := p.peek()
		if ch == '#' && commentPos == -1 {
			if p.pos == lineStart && hasPrecedingWS {
				commentPos = p.pos
			} else if p.pos > lineStart && (p.src[p.pos-1] == ' ' || p.src[p.pos-1] == '\t') {
				commentPos = p.pos
			}
		}
		p.advance()
	}
	lineEnd := p.pos
	if !p.eof() && p.peek() == '\n' {
		p.advance()
	}

	if commentPos >= 0 {
		val := strings.TrimSpace(p.src[lineStart:commentPos])
		comment := strings.TrimSpace(p.src[commentPos+1 : lineEnd])
		return val, comment
	}

	return strings.TrimSpace(p.src[lineStart:lineEnd]), ""
}

func (p *parser) finalize() {
	// Map from key to list of indices in p.items so we can resolve references
	// in definition order while still detecting forward/mutual cycles (A=${B}, B=${A}).
	indicesByKey := make(map[string][]int, len(p.items))
	for i, it := range p.items {
		indicesByKey[it.entry.Key] = append(indicesByKey[it.entry.Key], i)
	}

	resolved := make([]bool, len(p.items))
	resolvedVal := make([]string, len(p.items))

	var resolveIndex func(idx int, visiting map[string]bool, depth int) string
	resolveIndex = func(idx int, visiting map[string]bool, depth int) string {
		if resolved[idx] {
			return resolvedVal[idx]
		}
		it := &p.items[idx]
		if !it.needsInterp {
			resolved[idx] = true
			resolvedVal[idx] = it.entry.RawValue
			return resolvedVal[idx]
		}

		visiting[it.entry.Key] = true
		val, hasInterp := p.expandValue(it.entry.RawValue, it.doubleQuote, it.entry.Line, it.entry.Column, idx, indicesByKey, visiting, depth, resolveIndex)
		delete(visiting, it.entry.Key)

		it.entry.Value = val
		it.entry.HasInterpolation = hasInterp
		resolved[idx] = true
		resolvedVal[idx] = val
		return val
	}

	for i := range p.items {
		resolveIndex(i, make(map[string]bool), 0)
	}

	// Populate EnvFile.Entries, EnvFile.ByKey, and EnvFile.Duplicates.
	linesByKey := make(map[string][]int, len(p.items))
	for _, it := range p.items {
		p.env.Entries = append(p.env.Entries, it.entry)
		p.env.ByKey[it.entry.Key] = it.entry
		linesByKey[it.entry.Key] = append(linesByKey[it.entry.Key], it.entry.Line)
	}
	for k, lines := range linesByKey {
		if len(lines) > 1 {
			p.env.Duplicates[k] = lines
		}
	}
	if len(p.env.Duplicates) == 0 {
		p.env.Duplicates = nil
	}
}

func (p *parser) expandValue(
	raw string,
	doubleQuote bool,
	entryLine int,
	entryCol int,
	currentIdx int,
	indicesByKey map[string][]int,
	visiting map[string]bool,
	depth int,
	resolveIndex func(idx int, visiting map[string]bool, depth int) string,
) (string, bool) {
	if depth > maxInterpolationDepth {
		p.addError(entryLine, entryCol, "variable interpolation exceeded maximum nesting depth")
		return "", true
	}

	var b strings.Builder
	b.Grow(len(raw))
	hasInterp := false

	for i := 0; i < len(raw); {
		ch := raw[i]

		// Handle escape sequences inside double-quoted strings.
		if doubleQuote && ch == '\\' && i+1 < len(raw) {
			next := raw[i+1]
			switch next {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '"':
				b.WriteByte('"')
			case '\\':
				b.WriteByte('\\')
			case '$':
				// Escaped dollar stays literal and is NOT interpolated.
				b.WriteByte('$')
			default:
				b.WriteByte('\\')
				b.WriteByte(next)
			}
			i += 2
			continue
		}

		// Handle variable interpolation when enabled.
		if !p.opts.NoInterpolate && ch == '$' {
			if i+1 < len(raw) && raw[i+1] == '{' {
				end := findMatchingBrace(raw, i+2)
				if end < 0 {
					p.addError(entryLine, entryCol, "unterminated variable interpolation '${'")
					b.WriteString(raw[i:])
					return b.String(), true
				}
				expr := raw[i+2 : end]
				hasInterp = true
				expanded := p.evalBracedExpr(expr, entryLine, entryCol, currentIdx, indicesByKey, visiting, depth, resolveIndex)
				b.WriteString(expanded)
				i = end + 1
				continue
			}

			if i+1 < len(raw) && isVarStart(raw[i+1]) {
				j := i + 2
				for j < len(raw) && isVarPart(raw[j]) {
					j++
				}
				varName := raw[i+1 : j]
				hasInterp = true
				val, _ := p.lookupVar(varName, entryLine, entryCol, currentIdx, indicesByKey, visiting, depth, resolveIndex)
				b.WriteString(val)
				i = j
				continue
			}
		}

		b.WriteByte(ch)
		i++
	}

	return b.String(), hasInterp
}

func (p *parser) evalBracedExpr(
	expr string,
	entryLine int,
	entryCol int,
	currentIdx int,
	indicesByKey map[string][]int,
	visiting map[string]bool,
	depth int,
	resolveIndex func(idx int, visiting map[string]bool, depth int) string,
) string {
	// Support ${VAR:-default}, ${VAR-default}, and ${VAR}.
	var varName, fallback string
	var hasFallback, fallbackOnEmpty bool

	if idx := strings.Index(expr, ":-"); idx >= 0 {
		varName = expr[:idx]
		fallback = expr[idx+2:]
		hasFallback = true
		fallbackOnEmpty = true
	} else if idx := strings.IndexByte(expr, '-'); idx >= 0 {
		varName = expr[:idx]
		fallback = expr[idx+1:]
		hasFallback = true
		fallbackOnEmpty = false
	} else {
		varName = expr
	}

	if varName == "" || !isValidKey(varName) {
		p.addError(entryLine, entryCol, fmt.Sprintf("invalid variable name %q in interpolation", varName))
		return ""
	}

	val, found := p.lookupVar(varName, entryLine, entryCol, currentIdx, indicesByKey, visiting, depth, resolveIndex)
	if !found || (fallbackOnEmpty && val == "") {
		if hasFallback {
			fb, _ := p.expandValue(fallback, false, entryLine, entryCol, currentIdx, indicesByKey, visiting, depth+1, resolveIndex)
			return fb
		}
		return ""
	}
	return val
}

func (p *parser) lookupVar(
	name string,
	entryLine int,
	entryCol int,
	currentIdx int,
	indicesByKey map[string][]int,
	visiting map[string]bool,
	depth int,
	resolveIndex func(idx int, visiting map[string]bool, depth int) string,
) (string, bool) {
	if visiting[name] {
		p.addError(entryLine, entryCol, fmt.Sprintf("cyclic variable interpolation detected for %q", name))
		return "", false
	}

	// Prefer the most recent definition preceding currentIdx.
	if idxs, ok := indicesByKey[name]; ok {
		prevIdx := -1
		for _, idx := range idxs {
			if idx < currentIdx {
				prevIdx = idx
			}
		}
		if prevIdx >= 0 {
			return resolveIndex(prevIdx, visiting, depth+1), true
		}

		// If defined later in the file, check whether resolving it forms a cycle
		// (e.g., A=${B}, B=${A}); otherwise, unexpanded forward refs stay unset
		// per previously-defined semantics.
		laterIdx := idxs[0]
		if laterIdx != currentIdx {
			_ = resolveIndex(laterIdx, visiting, depth+1)
		}
	}

	if p.opts.LookupEnv != nil {
		if v, ok := p.opts.LookupEnv(name); ok {
			return v, true
		}
	}

	return "", false
}

func findMatchingBrace(s string, start int) int {
	depth := 1
	for i := start; i < len(s); i++ {
		if s[i] == '$' && i+1 < len(s) && s[i+1] == '{' {
			depth++
			i++
			continue
		}
		if s[i] == '}' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func isValidKey(k string) bool {
	if len(k) == 0 || !isVarStart(k[0]) {
		return false
	}
	for i := 1; i < len(k); i++ {
		c := k[i]
		if !isVarPart(c) && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func isVarStart(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
}

func isVarPart(c byte) bool {
	return isVarStart(c) || (c >= '0' && c <= '9')
}

func joinComments(leading []string, inline string) string {
	var parts []string
	for _, c := range leading {
		if c != "" {
			parts = append(parts, c)
		}
	}
	if inline != "" {
		parts = append(parts, inline)
	}
	return strings.Join(parts, "\n")
}
