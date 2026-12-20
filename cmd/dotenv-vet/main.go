// Command dotenv-vet validates .env files against .env.schema, scans source
// code for missing or unused environment variables, detects secret leaks, and
// compares environment files for drift.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/azidovex/dotenv-vet/internal/model"
	"github.com/azidovex/dotenv-vet/internal/report"
)

// version is set at build time via -ldflags "-X main.version=vX.Y.Z".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printRootUsage(stdout)
		return model.ExitOK
	}

	cmd := args[0]
	rest := args[1:]

	switch cmd {
	case "-h", "--help", "help":
		printRootUsage(stdout)
		return model.ExitOK
	case "-v", "--version", "version":
		fmt.Fprintf(stdout, "dotenv-vet %s\n", version)
		return model.ExitOK
	case "check":
		return cmdCheck(rest, stdout, stderr)
	case "scan":
		return cmdScan(rest, stdout, stderr)
	case "diff":
		return cmdDiff(rest, stdout, stderr)
	case "secrets":
		return cmdSecrets(rest, stdout, stderr)
	case "init":
		return cmdInit(rest, stdout, stderr)
	case "gen-example":
		return cmdGenExample(rest, stdout, stderr)
	case "gen-schema":
		return cmdGenSchema(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "dotenv-vet: unknown command %q\n\n", cmd)
		printRootUsage(stderr)
		return model.ExitUsageError
	}
}

func printRootUsage(w io.Writer) {
	fmt.Fprint(w, `dotenv-vet — go vet for your .env files

Usage:
  dotenv-vet <command> [flags] [args]

Commands:
  check [file]          Validate .env against .env.schema and check for issues
  scan [dir]            Scan source code for missing/unused env references
  diff <fileA> <fileB>  Compare two .env files for structural and value drift
  secrets [path]        Scan files, directories, or staged git changes for secrets
  init [dir]            Scaffold .env.schema and .dotenv-vet.toml
  gen-example [file]    Generate a sanitized .env.example with secrets stripped
  gen-schema [file]     Infer a typed .env.schema from an existing .env file
  version               Print dotenv-vet version

Run 'dotenv-vet <command> --help' for command-specific flags.
`)
}

type commonReportFlags struct {
	formatStr string
	noColor   bool
	output    string
	strict    bool
}

func registerReportFlags(fs *flag.FlagSet, cf *commonReportFlags) {
	fs.StringVar(&cf.formatStr, "format", "table", "Output format: table, json, sarif, or junit")
	fs.StringVar(&cf.formatStr, "f", "table", "Shorthand for --format")
	fs.BoolVar(&cf.noColor, "no-color", false, "Disable ANSI color output")
	fs.StringVar(&cf.output, "output", "", "Write report to file instead of stdout")
	fs.StringVar(&cf.output, "out", "", "Alias for --output")
	fs.StringVar(&cf.output, "o", "", "Shorthand for --output")
	fs.BoolVar(&cf.strict, "strict", false, "Fail with exit code 1 on warnings as well as errors")
}

// parseFlags reorders flags before positional arguments (respecting "--") so
// callers can write flags either before or after positional arguments.
func parseFlags(fs *flag.FlagSet, args []string) error {
	reordered := reorderFlags(fs, args)
	return fs.Parse(reordered)
}

func reorderFlags(fs *flag.FlagSet, args []string) []string {
	type boolFlagger interface {
		IsBoolFlag() bool
	}

	isBool := func(name string) bool {
		if name == "h" || name == "help" {
			return true
		}
		fl := fs.Lookup(name)
		if fl == nil {
			return false
		}
		bf, ok := fl.Value.(boolFlagger)
		return ok && bf.IsBoolFlag()
	}

	var flagArgs []string
	var posArgs []string

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			// If value is not attached via '=', consume next arg for non-bool flags.
			if !strings.Contains(a, "=") {
				name := strings.TrimLeft(a, "-")
				if !isBool(name) && i+1 < len(args) {
					i++
					flagArgs = append(flagArgs, args[i])
				}
			}
			continue
		}
		posArgs = append(posArgs, a)
	}

	return append(flagArgs, posArgs...)
}

func handleFlagError(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return model.ExitOK
	}
	return model.ExitUsageError
}

func flagWasSet(fs *flag.FlagSet, names ...string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		for _, n := range names {
			if f.Name == n {
				found = true
				return
			}
		}
	})
	return found
}

func emitReport(stdout, stderr io.Writer, rep model.Report, cf commonReportFlags) int {
	format, err := report.ParseFormat(cf.formatStr)
	if err != nil {
		fmt.Fprintf(stderr, "dotenv-vet: %v\n", err)
		return model.ExitUsageError
	}

	opts := report.Options{
		Format:  format,
		NoColor: cf.noColor || cf.output != "",
		Version: version,
		Strict:  cf.strict,
	}

	if cf.output != "" {
		var buf bytes.Buffer
		if err := report.Render(&buf, rep, opts); err != nil {
			fmt.Fprintf(stderr, "dotenv-vet: failed to render report: %v\n", err)
			return model.ExitUsageError
		}
		if err := os.WriteFile(cf.output, buf.Bytes(), 0o644); err != nil {
			fmt.Fprintf(stderr, "dotenv-vet: failed to write %s: %v\n", cf.output, err)
			return model.ExitUsageError
		}
		return rep.ExitCode(cf.strict)
	}

	if err := report.Render(stdout, rep, opts); err != nil {
		fmt.Fprintf(stderr, "dotenv-vet: failed to render report: %v\n", err)
		return model.ExitUsageError
	}
	return rep.ExitCode(cf.strict)
}

func writeOutputOrStdout(stdout, stderr io.Writer, outPath, content string) int {
	if outPath != "" {
		if err := os.WriteFile(outPath, []byte(content), 0o644); err != nil {
			fmt.Fprintf(stderr, "dotenv-vet: failed to write %s: %v\n", outPath, err)
			return model.ExitUsageError
		}
		return model.ExitOK
	}
	if _, err := io.WriteString(stdout, content); err != nil {
		fmt.Fprintf(stderr, "dotenv-vet: write error: %v\n", err)
		return model.ExitUsageError
	}
	return model.ExitOK
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
