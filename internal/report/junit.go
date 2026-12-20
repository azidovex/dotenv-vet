package report

import (
	"encoding/xml"
	"fmt"
	"io"
	"strings"

	"github.com/azidovex/dotenv-vet/internal/model"
)

type junitTestSuites struct {
	XMLName  xml.Name         `xml:"testsuites"`
	Name     string           `xml:"name,attr"`
	Tests    int              `xml:"tests,attr"`
	Failures int              `xml:"failures,attr"`
	Errors   int              `xml:"errors,attr"`
	Time     string           `xml:"time,attr"`
	Suites   []junitTestSuite `xml:"testsuite"`
}

type junitTestSuite struct {
	Name      string          `xml:"name,attr"`
	Tests     int             `xml:"tests,attr"`
	Failures  int             `xml:"failures,attr"`
	Errors    int             `xml:"errors,attr"`
	Skipped   int             `xml:"skipped,attr"`
	Time      string          `xml:"time,attr"`
	TestCases []junitTestCase `xml:"testcase"`
}

type junitTestCase struct {
	ClassName string        `xml:"classname,attr"`
	Name      string        `xml:"name,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
	SystemOut string        `xml:"system-out,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Body    string `xml:",chardata"`
}

func renderJUnit(w io.Writer, rep model.Report, opts Options) error {
	suiteName := "dotenv-vet"
	if rep.Command != "" {
		suiteName += " " + rep.Command
	}
	if rep.Target != "" {
		suiteName += " (" + rep.Target + ")"
	}

	durationSec := fmt.Sprintf("%.3f", float64(rep.DurationMs)/1000.0)

	var cases []junitTestCase
	failures := 0

	if len(rep.Findings) == 0 {
		cases = []junitTestCase{
			{
				ClassName: "dotenv-vet",
				Name:      sanitizeXMLText(suiteName),
			},
		}
	} else {
		cases = make([]junitTestCase, 0, len(rep.Findings))
		for _, f := range rep.Findings {
			className := "dotenv-vet"
			if f.Category != "" {
				className += "." + string(f.Category)
			}

			tcName := f.RuleID
			if tcName == "" {
				tcName = string(f.Category)
			}
			if loc := f.Location.String(); loc != "" {
				tcName += " (" + loc + ")"
			} else if f.Key != "" {
				tcName += " (" + f.Key + ")"
			}

			var detail strings.Builder
			if loc := f.Location.String(); loc != "" {
				fmt.Fprintf(&detail, "Location: %s\n", loc)
			}
			if f.Key != "" {
				fmt.Fprintf(&detail, "Key: %s\n", f.Key)
			}
			fmt.Fprintf(&detail, "Rule: %s\n", f.RuleID)
			fmt.Fprintf(&detail, "Severity: %s\n", f.Severity)
			fmt.Fprintf(&detail, "Message: %s\n", f.Message)
			if f.RedactedSnippet != "" {
				fmt.Fprintf(&detail, "Value: %s\n", f.RedactedSnippet)
			}
			if f.Hint != "" {
				fmt.Fprintf(&detail, "Hint: %s\n", f.Hint)
			}

			tc := junitTestCase{
				ClassName: sanitizeXMLText(className),
				Name:      sanitizeXMLText(tcName),
			}

			isFailure := f.Severity == model.SeverityError ||
				(opts.Strict && f.Severity == model.SeverityWarning)
			if !isFailure {
				tc.SystemOut = sanitizeXMLText(detail.String())
			} else {
				failures++
				tc.Failure = &junitFailure{
					Message: sanitizeXMLText(f.Message),
					Type:    sanitizeXMLText(string(f.Severity)),
					Body:    sanitizeXMLText(detail.String()),
				}
			}
			cases = append(cases, tc)
		}
	}

	root := junitTestSuites{
		Name:     "dotenv-vet",
		Tests:    len(cases),
		Failures: failures,
		Errors:   0,
		Time:     durationSec,
		Suites: []junitTestSuite{
			{
				Name:      sanitizeXMLText(suiteName),
				Tests:     len(cases),
				Failures:  failures,
				Errors:    0,
				Skipped:   0,
				Time:      durationSec,
				TestCases: cases,
			},
		},
	}

	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(root); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}

// sanitizeXMLText strips characters forbidden in XML 1.0 (control chars other
// than tab, LF, CR) so marshaled JUnit XML is always strictly valid.
func sanitizeXMLText(s string) string {
	return strings.Map(func(r rune) rune {
		if r == 0x09 || r == 0x0A || r == 0x0D ||
			(r >= 0x20 && r <= 0xD7FF) ||
			(r >= 0xE000 && r <= 0xFFFD) ||
			(r >= 0x10000 && r <= 0x10FFFF) {
			return r
		}
		return -1
	}, s)
}
