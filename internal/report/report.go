// Package report renders model.Report diagnostics in terminal table, JSON,
// SARIF 2.1.0, and JUnit XML formats.
package report

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/azidovex/dotenv-vet/internal/model"
)

// Format identifies a supported output format for dotenv-vet reports.
type Format string

const (
	FormatTable Format = "table"
	FormatJSON  Format = "json"
	FormatSARIF Format = "sarif"
	FormatJUnit Format = "junit"
)

// DefaultToolURI is the canonical project URL embedded in SARIF reports.
const DefaultToolURI = "https://github.com/azidovex/dotenv-vet"

// ParseFormat validates and normalizes a format flag value.
func ParseFormat(s string) (Format, error) {
	switch Format(strings.ToLower(strings.TrimSpace(s))) {
	case "", FormatTable:
		return FormatTable, nil
	case FormatJSON:
		return FormatJSON, nil
	case FormatSARIF:
		return FormatSARIF, nil
	case FormatJUnit:
		return FormatJUnit, nil
	default:
		return "", fmt.Errorf("unsupported format %q (expected table, json, sarif, or junit)", s)
	}
}

// Options configures report rendering across all formats.
type Options struct {
	Format     Format
	NoColor    bool
	ForceColor bool // Used in tests or explicit --color overrides.
	Version    string
	ToolURI    string
	Strict     bool
}

// Render writes rep to w using the format specified in opts.
func Render(w io.Writer, rep model.Report, opts Options) error {
	if rep.Findings == nil {
		rep.Findings = []model.Finding{}
	}
	if rep.Summary.Total == 0 && len(rep.Findings) > 0 {
		rep.Summary = model.ComputeSummary(rep.Findings)
	}
	rep.Summary.Passed = rep.ExitCode(opts.Strict) == model.ExitOK

	format := opts.Format
	if format == "" {
		format = FormatTable
	}

	switch format {
	case FormatTable:
		return renderTable(w, rep, opts)
	case FormatJSON:
		return renderJSON(w, rep)
	case FormatSARIF:
		return renderSARIF(w, rep, opts)
	case FormatJUnit:
		return renderJUnit(w, rep, opts)
	default:
		return fmt.Errorf("unsupported report format %q", format)
	}
}

// IsTerminal reports whether w is backed by an interactive terminal device.
func IsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// useColor decides whether ANSI color codes should be emitted for w.
func useColor(w io.Writer, opts Options) bool {
	if opts.NoColor {
		return false
	}
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if opts.ForceColor {
		return true
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	return IsTerminal(w)
}
