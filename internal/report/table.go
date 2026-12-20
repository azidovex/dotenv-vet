package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/azidovex/dotenv-vet/internal/model"
)

const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiDim    = "\x1b[2m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiCyan   = "\x1b[36m"
	ansiBgRed  = "\x1b[41;97;1m"
	ansiBgGrn  = "\x1b[42;30;1m"
)

type styler struct {
	color bool
}

func (s styler) wrap(code, text string) string {
	if !s.color || text == "" {
		return text
	}
	return code + text + ansiReset
}

func renderTable(w io.Writer, rep model.Report, opts Options) error {
	st := styler{color: useColor(w, opts)}

	var b strings.Builder

	passed := rep.ExitCode(opts.Strict) == model.ExitOK

	if len(rep.Findings) > 0 {
		// Compute column widths for crisp alignment.
		locWidth := len("LOCATION")
		sevWidth := len("SEV")
		ruleWidth := len("RULE")

		type row struct {
			loc  string
			sev  string
			rule string
			f    model.Finding
		}
		rows := make([]row, 0, len(rep.Findings))
		for _, f := range rep.Findings {
			loc := f.Location.String()
			if loc == "" {
				loc = "-"
			}
			sev := severityLabel(f.Severity)
			rule := f.RuleID
			if rule == "" {
				rule = string(f.Category)
			}
			if len(loc) > locWidth {
				locWidth = len(loc)
			}
			if len(sev) > sevWidth {
				sevWidth = len(sev)
			}
			if len(rule) > ruleWidth {
				ruleWidth = len(rule)
			}
			rows = append(rows, row{loc: loc, sev: sev, rule: rule, f: f})
		}

		// Cap location column so very long paths don't push messages off screen.
		if locWidth > 44 {
			locWidth = 44
		}

		// Header row.
		header := fmt.Sprintf("%-*s  %-*s  %-*s  %s",
			locWidth, "LOCATION",
			sevWidth, "SEV",
			ruleWidth, "RULE",
			"MESSAGE",
		)
		b.WriteString(st.wrap(ansiBold, header))
		b.WriteByte('\n')
		b.WriteString(st.wrap(ansiDim, strings.Repeat("-", len(header)+8)))
		b.WriteByte('\n')

		for _, r := range rows {
			locPadded := padRight(r.loc, locWidth)
			sevPadded := padRight(r.sev, sevWidth)
			rulePadded := padRight(r.rule, ruleWidth)

			sevStyled := styleSeverity(st, r.f.Severity, sevPadded)
			locStyled := st.wrap(ansiCyan, locPadded)
			ruleStyled := st.wrap(ansiDim, rulePadded)

			fmt.Fprintf(&b, "%s  %s  %s  %s\n", locStyled, sevStyled, ruleStyled, r.f.Message)

			if r.f.RedactedSnippet != "" {
				fmt.Fprintf(&b, "    %s %s\n",
					st.wrap(ansiDim, "value:"),
					st.wrap(ansiYellow, r.f.RedactedSnippet),
				)
			}
			if r.f.Hint != "" {
				fmt.Fprintf(&b, "    %s %s\n",
					st.wrap(ansiDim, "hint:"),
					r.f.Hint,
				)
			}
		}
		b.WriteByte('\n')
	}

	// Summary footer line with pass/fail badge.
	badge := "PASS"
	if passed {
		badge = st.wrap(ansiBgGrn, " PASS ")
	} else {
		badge = st.wrap(ansiBgRed, " FAIL ")
	}

	cmdLabel := "dotenv-vet"
	if rep.Command != "" {
		cmdLabel += " " + rep.Command
	}
	if rep.Target != "" {
		cmdLabel += fmt.Sprintf(" (%s)", rep.Target)
	}

	errPart := fmt.Sprintf("%d error(s)", rep.Summary.Errors)
	if rep.Summary.Errors > 0 {
		errPart = st.wrap(ansiRed+ansiBold, errPart)
	}
	warnPart := fmt.Sprintf("%d warning(s)", rep.Summary.Warnings)
	if rep.Summary.Warnings > 0 {
		warnPart = st.wrap(ansiYellow, warnPart)
	}
	infoPart := fmt.Sprintf("%d info", rep.Summary.Info)

	fmt.Fprintf(&b, "%s %s — %s, %s, %s (%dms)\n",
		badge,
		st.wrap(ansiBold, cmdLabel),
		errPart,
		warnPart,
		infoPart,
		rep.DurationMs,
	)

	_, err := io.WriteString(w, b.String())
	return err
}

func severityLabel(s model.Severity) string {
	switch s {
	case model.SeverityError:
		return "ERROR"
	case model.SeverityWarning:
		return "WARN"
	case model.SeverityInfo:
		return "INFO"
	default:
		return strings.ToUpper(string(s))
	}
}

func styleSeverity(st styler, s model.Severity, padded string) string {
	switch s {
	case model.SeverityError:
		return st.wrap(ansiRed+ansiBold, padded)
	case model.SeverityWarning:
		return st.wrap(ansiYellow+ansiBold, padded)
	case model.SeverityInfo:
		return st.wrap(ansiCyan, padded)
	default:
		return padded
	}
}

func padRight(s string, width int) string {
	if len(s) >= width {
		return s
	}
	return s + strings.Repeat(" ", width-len(s))
}
