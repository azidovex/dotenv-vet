package dotenv

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azidovex/dotenv-vet/internal/model"
)

func TestParseBasicAndBOMAndCRLF(t *testing.T) {
	input := "\xEF\xBB\xBF" +
		"# File header\r\n" +
		"\r\n" +
		"# Database URL\r\n" +
		"export DATABASE_URL=postgres://localhost:5432/app\r\n" +
		"PORT = 8080 # inline port comment\r\n" +
		"EMPTY=\r\n" +
		"EMPTY_COMMENT= # only comment\r\n" +
		"HASH_INSIDE=foo#bar\r\n" +
		"DOT.KEY=dotted\r\n" +
		"DASH-KEY=dashed\r\n"

	env, err := Parse(strings.NewReader(input), ".env")
	if err != nil {
		t.Fatalf("Parse returned unexpected error: %v", err)
	}
	if len(env.Errors) != 0 {
		t.Fatalf("unexpected parse errors: %+v", env.Errors)
	}
	if len(env.Entries) != 7 {
		t.Fatalf("expected 7 entries, got %d", len(env.Entries))
	}

	e, ok := env.Get("DATABASE_URL")
	if !ok {
		t.Fatal("DATABASE_URL missing")
	}
	if e.Value != "postgres://localhost:5432/app" || !e.Exported || e.Line != 4 || e.Comment != "Database URL" {
		t.Errorf("unexpected DATABASE_URL entry: %+v", e)
	}

	port, ok := env.Get("PORT")
	if !ok || port.Value != "8080" || port.Comment != "inline port comment" || port.Line != 5 {
		t.Errorf("unexpected PORT entry: %+v", port)
	}

	empty, ok := env.Get("EMPTY")
	if !ok || empty.Value != "" {
		t.Errorf("unexpected EMPTY entry: %+v", empty)
	}

	emptyComment, ok := env.Get("EMPTY_COMMENT")
	if !ok || emptyComment.Value != "" || emptyComment.Comment != "only comment" {
		t.Errorf("unexpected EMPTY_COMMENT entry: %+v", emptyComment)
	}

	hashInside, ok := env.Get("HASH_INSIDE")
	if !ok || hashInside.Value != "foo#bar" {
		t.Errorf("unexpected HASH_INSIDE entry: %+v", hashInside)
	}

	if v, _ := env.Get("DOT.KEY"); v.Value != "dotted" {
		t.Errorf("unexpected DOT.KEY: %+v", v)
	}
	if v, _ := env.Get("DASH-KEY"); v.Value != "dashed" {
		t.Errorf("unexpected DASH-KEY: %+v", v)
	}
}

func TestParseQuotesMultilineAndEscapes(t *testing.T) {
	input := strings.Join([]string{
		`SINGLE='literal \n $VAR \'`,
		`SINGLE_MULTI='line1`,
		`line2' # single multi comment`,
		`DOUBLE="hello\nworld\r\t\"\\\$LITERAL"`,
		`DOUBLE_MULTI="first`,
		`second"`,
		`BACKTICK=` + "`contains 'single' and \"double\" and $VAR`",
		`BACKTICK_MULTI=` + "`row1",
		`row2` + "` # backtick comment",
		`UNKNOWN_ESC="a\zb"`,
	}, "\n")

	env, err := ParseBytes([]byte(input), "quotes.env")
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}
	if len(env.Errors) != 0 {
		t.Fatalf("unexpected parse errors: %+v", env.Errors)
	}

	checks := []struct {
		key   string
		val   string
		style model.QuoteStyle
	}{
		{"SINGLE", `literal \n $VAR \`, model.QuoteSingle},
		{"SINGLE_MULTI", "line1\nline2", model.QuoteSingle},
		{"DOUBLE", "hello\nworld\r\t\"\\$LITERAL", model.QuoteDouble},
		{"DOUBLE_MULTI", "first\nsecond", model.QuoteDouble},
		{"BACKTICK", `contains 'single' and "double" and $VAR`, model.QuoteBacktick},
		{"BACKTICK_MULTI", "row1\nrow2", model.QuoteBacktick},
		{"UNKNOWN_ESC", `a\zb`, model.QuoteDouble},
	}

	for _, tc := range checks {
		e, ok := env.Get(tc.key)
		if !ok {
			t.Errorf("missing key %s", tc.key)
			continue
		}
		if e.Value != tc.val {
			t.Errorf("key %s: got value %q, want %q", tc.key, e.Value, tc.val)
		}
		if e.QuoteStyle != tc.style {
			t.Errorf("key %s: got quote style %q, want %q", tc.key, e.QuoteStyle, tc.style)
		}
	}

	if e, _ := env.Get("DOUBLE"); e.HasInterpolation {
		t.Errorf("escaped \\$LITERAL should not set HasInterpolation")
	}
	if e, _ := env.Get("SINGLE_MULTI"); e.Comment != "single multi comment" {
		t.Errorf("SINGLE_MULTI comment got %q", e.Comment)
	}
	if e, _ := env.Get("BACKTICK_MULTI"); e.Comment != "backtick comment" {
		t.Errorf("BACKTICK_MULTI comment got %q", e.Comment)
	}
}

func TestParseInterpolationAndDefaults(t *testing.T) {
	input := strings.Join([]string{
		`HOST=localhost`,
		`PORT=5432`,
		`EMPTY=`,
		`URL="postgres://${HOST}:${PORT}/db"`,
		`SHORT=http://$HOST:$PORT`,
		`FALLBACK_UNSET=${MISSING:-default_val}`,
		`FALLBACK_EMPTY=${EMPTY:-empty_fallback}`,
		`FALLBACK_DASH_EMPTY=${EMPTY-should_stay_empty}`,
		`FALLBACK_DASH_UNSET=${MISSING-unset_fallback}`,
		`NESTED=${MISSING:-${HOST}_suffix}`,
		`FROM_OS=${OS_ONLY}`,
		`NO_VAR_DOLLAR=price$5`,
		`REDEF=first`,
		`USE_REDEF=${REDEF}`,
		`REDEF=second`,
	}, "\n")

	opts := Options{
		LookupEnv: func(key string) (string, bool) {
			if key == "OS_ONLY" {
				return "from_process_env", true
			}
			return "", false
		},
	}

	env, err := ParseBytesWithOptions([]byte(input), "interp.env", opts)
	if err != nil {
		t.Fatalf("ParseBytesWithOptions failed: %v", err)
	}
	if len(env.Errors) != 0 {
		t.Fatalf("unexpected parse errors: %+v", env.Errors)
	}

	want := map[string]string{
		"URL":                 "postgres://localhost:5432/db",
		"SHORT":               "http://localhost:5432",
		"FALLBACK_UNSET":      "default_val",
		"FALLBACK_EMPTY":      "empty_fallback",
		"FALLBACK_DASH_EMPTY": "",
		"FALLBACK_DASH_UNSET": "unset_fallback",
		"NESTED":              "localhost_suffix",
		"FROM_OS":             "from_process_env",
		"NO_VAR_DOLLAR":       "price$5",
		"USE_REDEF":           "first",
		"REDEF":               "second",
	}

	for k, w := range want {
		e, ok := env.Get(k)
		if !ok {
			t.Errorf("missing key %s", k)
			continue
		}
		if e.Value != w {
			t.Errorf("key %s: got %q, want %q", k, e.Value, w)
		}
	}

	if e, _ := env.Get("URL"); !e.HasInterpolation {
		t.Errorf("URL should have HasInterpolation=true")
	}
	if e, _ := env.Get("HOST"); e.HasInterpolation {
		t.Errorf("HOST should have HasInterpolation=false")
	}
	if len(env.Duplicates["REDEF"]) != 2 {
		t.Errorf("expected REDEF duplicate on 2 lines, got %v", env.Duplicates["REDEF"])
	}
}

func TestParseNoInterpolateOption(t *testing.T) {
	input := "A=1\nB=${A}\nC=\"$A\"\n"
	env, err := ParseBytesWithOptions([]byte(input), "nointerp.env", Options{NoInterpolate: true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if v, _ := env.Get("B"); v.Value != "${A}" || v.HasInterpolation {
		t.Errorf("expected literal ${A}, got %+v", v)
	}
	if v, _ := env.Get("C"); v.Value != "$A" || v.HasInterpolation {
		t.Errorf("expected literal $A, got %+v", v)
	}
}

func TestParseCyclicInterpolation(t *testing.T) {
	input := "A=${B}\nB=${A}\nSELF=${SELF}\n"
	env, err := ParseBytes([]byte(input), "cycle.env")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(env.Errors) < 2 {
		t.Fatalf("expected cycle parse errors, got %+v", env.Errors)
	}
	foundCycle := false
	for _, pe := range env.Errors {
		if strings.Contains(pe.Message, "cyclic") {
			foundCycle = true
		}
	}
	if !foundCycle {
		t.Errorf("expected cyclic error message, got %+v", env.Errors)
	}
}

func TestParseSyntaxErrorsAndRecovery(t *testing.T) {
	input := strings.Join([]string{
		"NO_EQUALS_LINE",
		"=empty_key",
		"123INVALID=foo",
		"BAD_TRAIL=\"hello\" extra",
		"UNTERM_INTERP=${OPEN",
		"BAD_VAR=${123BAD}",
		"GOOD_AFTER=ok",
		"UNTERM_SINGLE='never closes",
	}, "\n")

	env, err := ParseBytes([]byte(input), "bad.env")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(env.Errors) < 6 {
		t.Fatalf("expected at least 6 parse errors, got %d: %+v", len(env.Errors), env.Errors)
	}
	if v, ok := env.Get("GOOD_AFTER"); !ok || v.Value != "ok" {
		t.Errorf("parser should recover and parse GOOD_AFTER=ok, got %+v (ok=%v)", v, ok)
	}

	// Also test unterminated double quote and backtick quote separately.
	for _, src := range []string{`A="unterminated`, "B=`unterminated"} {
		e2, err := ParseBytes([]byte(src), "u.env")
		if err != nil || len(e2.Errors) == 0 {
			t.Errorf("expected unterminated quote error for %q, got errs=%v", src, e2.Errors)
		}
	}
}

func TestParseFileAndParseFindings(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".env")
	content := "A=1\nA=2\nBADLINE\n"
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	env, err := ParseFile(p)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}

	findings := ParseFindings(env)
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings (1 syntax + 1 duplicate), got %d: %+v", len(findings), findings)
	}

	var hasSyntax, hasDup bool
	for _, f := range findings {
		if f.RuleID == RuleParseSyntax && f.Severity == model.SeverityError {
			hasSyntax = true
		}
		if f.RuleID == RuleParseDuplicate && f.Severity == model.SeverityWarning && f.Key == "A" {
			hasDup = true
		}
	}
	if !hasSyntax || !hasDup {
		t.Errorf("expected syntax and duplicate findings, got %+v", findings)
	}

	if ParseFindings(nil) != nil {
		t.Error("ParseFindings(nil) should return nil")
	}

	if _, err := ParseFile(filepath.Join(dir, "does-not-exist.env")); err == nil {
		t.Error("expected error for nonexistent file")
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) {
	return 0, errors.New("read boom")
}

func TestParseReaderError(t *testing.T) {
	if _, err := Parse(errReader{}, "err.env"); err == nil {
		t.Error("expected error from failing reader")
	}
}

func TestParseExportAsKeyName(t *testing.T) {
	// "export=1" has key "export" (not an export prefix).
	env, err := ParseBytes([]byte("export=1\nexport REAL=2\n"), "exp.env")
	if err != nil {
		t.Fatal(err)
	}
	if len(env.Errors) != 0 {
		t.Fatalf("unexpected errors: %+v", env.Errors)
	}
	e1, ok := env.Get("export")
	if !ok || e1.Value != "1" || e1.Exported {
		t.Errorf("unexpected export=1 entry: %+v", e1)
	}
	e2, ok := env.Get("REAL")
	if !ok || e2.Value != "2" || !e2.Exported {
		t.Errorf("unexpected export REAL=2 entry: %+v", e2)
	}
}

func TestParseStandaloneCR(t *testing.T) {
	env, err := ParseBytes([]byte("A=1\rB=2\r"), "cr.env")
	if err != nil {
		t.Fatal(err)
	}
	if len(env.Entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(env.Entries))
	}
}

func TestParseOversizedFileAndReader(t *testing.T) {
	dir := t.TempDir()
	bigPath := filepath.Join(dir, "huge.env")
	f, err := os.Create(bigPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxFileSize + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	if _, err := ParseFile(bigPath); err == nil || !strings.Contains(err.Error(), "exceeds maximum allowed size") {
		t.Errorf("expected oversized file error, got %v", err)
	}

	oversized := bytes.NewReader(make([]byte, MaxFileSize+1))
	if _, err := Parse(oversized, "stream.env"); err == nil || !strings.Contains(err.Error(), "exceeds maximum allowed size") {
		t.Errorf("expected oversized reader error, got %v", err)
	}
}

func FuzzParseDotenv(f *testing.F) {
	seeds := [][]byte{
		[]byte("KEY=value\n"),
		[]byte("\xEF\xBB\xBFexport FOO=\"bar\\n${KEY:-default}\" # comment\r\n"),
		[]byte("A=${B}\nB=${A}\n"),
		[]byte("MULTI='line1\nline2'\nBT=`a\"b'c`\n"),
		[]byte("BAD\n=val\n\"unterminated\n"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		env, err := ParseBytes(data, "fuzz.env")
		if err != nil {
			t.Fatalf("ParseBytes returned unexpected error: %v", err)
		}
		if env == nil {
			t.Fatal("ParseBytes returned nil EnvFile")
		}
		_ = ParseFindings(env)
		// Ensure Parse with bytes.NewReader agrees with ParseBytes.
		env2, err := Parse(bytes.NewReader(data), "fuzz.env")
		if err != nil {
			t.Fatalf("Parse returned unexpected error: %v", err)
		}
		if len(env.Entries) != len(env2.Entries) {
			t.Fatalf("entry count mismatch: %d vs %d", len(env.Entries), len(env2.Entries))
		}
	})
}
