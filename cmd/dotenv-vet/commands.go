package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/azidovex/dotenv-vet/internal/codescan"
	"github.com/azidovex/dotenv-vet/internal/diff"
	"github.com/azidovex/dotenv-vet/internal/dotenv"
	"github.com/azidovex/dotenv-vet/internal/gen"
	"github.com/azidovex/dotenv-vet/internal/model"
	"github.com/azidovex/dotenv-vet/internal/schema"
	"github.com/azidovex/dotenv-vet/internal/secrets"
)

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	start := time.Now()
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var envPath string
	var schemaPath string
	var examplePath string
	var dirPath string
	var allowDuplicates bool
	var cf commonReportFlags

	fs.StringVar(&envPath, "env", ".env", "Path to .env file to validate")
	fs.StringVar(&schemaPath, "schema", "", "Path to .env.schema (default: .env.schema next to .env)")
	fs.StringVar(&examplePath, "example", "", "Optional path to .env.example for drift checking")
	fs.StringVar(&dirPath, "dir", "", "Optional root directory to also run code scanning")
	fs.BoolVar(&allowDuplicates, "allow-duplicates", false, "Allow duplicate keys in .env without warning")
	registerReportFlags(fs, &cf)

	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: dotenv-vet check [file] [flags]")
		fs.PrintDefaults()
	}

	if err := parseFlags(fs, args); err != nil {
		return handleFlagError(err)
	}

	if fs.NArg() > 1 {
		fmt.Fprintf(stderr, "dotenv-vet check: expected at most 1 positional argument, got %d\n", fs.NArg())
		return model.ExitUsageError
	}

	cfg := loadConfig(".")
	applyCommonConfig(fs, cfg, &cf)

	if fs.NArg() == 1 {
		envPath = fs.Arg(0)
	} else if !flagWasSet(fs, "env") && cfg.HasEnv {
		envPath = cfg.Env
	}

	envFile, err := dotenv.ParseFile(envPath)
	if err != nil {
		fmt.Fprintf(stderr, "dotenv-vet check: %v\n", err)
		return model.ExitUsageError
	}

	// Resolve schema path: explicit flag must exist; otherwise check .dotenv-vet.toml
	// (when targeting CWD) or auto-detect .env.schema next to envPath.
	schemaExplicit := flagWasSet(fs, "schema")
	if !schemaExplicit {
		if cfg.HasSchema && fs.NArg() == 0 && fileExists(cfg.Schema) {
			schemaPath = cfg.Schema
		} else {
			candidate := filepath.Join(filepath.Dir(envPath), ".env.schema")
			if fileExists(candidate) {
				schemaPath = candidate
			}
		}
	}

	var sch *model.Schema
	if schemaPath != "" {
		sch, err = schema.ParseFile(schemaPath)
		if err != nil {
			fmt.Fprintf(stderr, "dotenv-vet check: %v\n", err)
			return model.ExitUsageError
		}
	}

	var findings []model.Finding

	// Parse errors & duplicate keys from .env.
	// When a schema is active, schema.Validate reports SCH007 for duplicates
	// (respecting allowDuplicates), so avoid emitting ENV002 twice.
	for _, f := range dotenv.ParseFindings(envFile) {
		if f.RuleID == "ENV002" && (allowDuplicates || sch != nil) {
			continue
		}
		findings = append(findings, f)
	}

	// Schema syntax errors and schema validation.
	if sch != nil {
		for _, pe := range sch.Errors {
			findings = append(findings, model.Finding{
				RuleID:   "SCH000",
				Severity: model.SeverityError,
				Category: model.CategoryParse,
				Message:  pe.Message,
				Location: model.Location{File: pe.File, Line: pe.Line, Column: pe.Column},
			})
		}
		valFindings := schema.Validate(envFile, sch, schema.ValidateOptions{
			Strict:          cf.strict,
			AllowDuplicates: allowDuplicates,
		})
		findings = append(findings, valFindings...)
	}

	// Optional drift check against .env.example.
	if examplePath != "" {
		exFile, err := dotenv.ParseFile(examplePath)
		if err != nil {
			fmt.Fprintf(stderr, "dotenv-vet check: %v\n", err)
			return model.ExitUsageError
		}
		_, driftFindings := diff.Diff(envFile, exFile, sch)
		findings = append(findings, driftFindings...)
	}

	// Optional code scan when --dir is specified.
	if dirPath != "" {
		res, err := codescan.ScanDir(context.Background(), dirPath, codescan.Options{})
		if err != nil {
			fmt.Fprintf(stderr, "dotenv-vet check: %v\n", err)
			return model.ExitUsageError
		}
		prefixCodeRefs(res.Refs, dirPath)
		envKeys := envKeyLocations(envFile)
		schemaKeys := schemaKeyLocations(sch)
		findings = append(findings, codescan.CrossCheck(res.Refs, envKeys, schemaKeys, codescan.DefaultIgnoreKeys())...)
	}

	// Check .env for leaked secrets.
	secOpts, secErr := cfg.secretOptions()
	if secErr != nil {
		fmt.Fprintf(stderr, "dotenv-vet check: %v\n", secErr)
		return model.ExitUsageError
	}
	findings = append(findings, secrets.ScanEnvFileWithOptions(envFile, secOpts)...)

	rep := model.Report{
		Command:  "check",
		Target:   envPath,
		Findings: findings,
	}
	rep.Finalize(time.Since(start).Milliseconds())

	return emitReport(stdout, stderr, rep, cf)
}

func cmdScan(args []string, stdout, stderr io.Writer) int {
	start := time.Now()
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var dirPath string
	var envPath string
	var schemaPath string
	var ignoreList string
	var workers int
	var cf commonReportFlags

	fs.StringVar(&dirPath, "dir", ".", "Root directory to scan")
	fs.StringVar(&envPath, "env", "", "Path to .env file (default: <dir>/.env)")
	fs.StringVar(&schemaPath, "schema", "", "Path to .env.schema (default: <dir>/.env.schema)")
	fs.StringVar(&ignoreList, "ignore", "", "Comma-separated env var names to ignore")
	fs.IntVar(&workers, "workers", 0, "Bounded worker-pool concurrency (0 = auto)")
	registerReportFlags(fs, &cf)

	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: dotenv-vet scan [dir] [flags]")
		fs.PrintDefaults()
	}

	if err := parseFlags(fs, args); err != nil {
		return handleFlagError(err)
	}

	if fs.NArg() > 1 {
		fmt.Fprintf(stderr, "dotenv-vet scan: expected at most 1 positional argument, got %d\n", fs.NArg())
		return model.ExitUsageError
	}

	cfg := loadConfig(".")
	applyCommonConfig(fs, cfg, &cf)

	if fs.NArg() == 1 {
		dirPath = fs.Arg(0)
	}

	envExplicit := flagWasSet(fs, "env")
	if !envExplicit {
		if cfg.HasEnv && filepath.Clean(dirPath) == "." {
			envPath = cfg.Env
		} else {
			envPath = filepath.Join(dirPath, ".env")
		}
	}
	schemaExplicit := flagWasSet(fs, "schema")
	if !schemaExplicit {
		if cfg.HasSchema && filepath.Clean(dirPath) == "." {
			schemaPath = cfg.Schema
		} else {
			schemaPath = filepath.Join(dirPath, ".env.schema")
		}
	}

	var envFile *model.EnvFile
	if envExplicit || fileExists(envPath) {
		var err error
		envFile, err = dotenv.ParseFile(envPath)
		if err != nil {
			fmt.Fprintf(stderr, "dotenv-vet scan: %v\n", err)
			return model.ExitUsageError
		}
	}

	var sch *model.Schema
	if schemaExplicit || fileExists(schemaPath) {
		var err error
		sch, err = schema.ParseFile(schemaPath)
		if err != nil {
			fmt.Fprintf(stderr, "dotenv-vet scan: %v\n", err)
			return model.ExitUsageError
		}
	}

	res, err := codescan.ScanDir(context.Background(), dirPath, codescan.Options{
		Workers: workers,
	})
	if err != nil {
		fmt.Fprintf(stderr, "dotenv-vet scan: %v\n", err)
		return model.ExitUsageError
	}
	prefixCodeRefs(res.Refs, dirPath)

	ignoreKeys := codescan.DefaultIgnoreKeys()
	if ignoreList != "" {
		for _, k := range strings.Split(ignoreList, ",") {
			k = strings.TrimSpace(k)
			if k != "" {
				ignoreKeys[k] = true
			}
		}
	}

	findings := codescan.CrossCheck(res.Refs, envKeyLocations(envFile), schemaKeyLocations(sch), ignoreKeys)

	rep := model.Report{
		Command:  "scan",
		Target:   dirPath,
		Findings: findings,
	}
	rep.Finalize(time.Since(start).Milliseconds())

	return emitReport(stdout, stderr, rep, cf)
}

func cmdDiff(args []string, stdout, stderr io.Writer) int {
	start := time.Now()
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var schemaPath string
	var cf commonReportFlags

	fs.StringVar(&schemaPath, "schema", "", "Optional path to .env.schema")
	registerReportFlags(fs, &cf)

	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: dotenv-vet diff <fileA> <fileB> [flags]")
		fs.PrintDefaults()
	}

	if err := parseFlags(fs, args); err != nil {
		return handleFlagError(err)
	}

	if fs.NArg() != 2 {
		fmt.Fprintf(stderr, "dotenv-vet diff: expected 2 file arguments (<fileA> <fileB>), got %d\n", fs.NArg())
		fs.Usage()
		return model.ExitUsageError
	}

	cfg := loadConfig(".")
	applyCommonConfig(fs, cfg, &cf)
	if !flagWasSet(fs, "schema") && cfg.HasSchema && fileExists(cfg.Schema) {
		schemaPath = cfg.Schema
	}

	fileAPath := fs.Arg(0)
	fileBPath := fs.Arg(1)

	envA, err := dotenv.ParseFile(fileAPath)
	if err != nil {
		fmt.Fprintf(stderr, "dotenv-vet diff: %v\n", err)
		return model.ExitUsageError
	}
	envB, err := dotenv.ParseFile(fileBPath)
	if err != nil {
		fmt.Fprintf(stderr, "dotenv-vet diff: %v\n", err)
		return model.ExitUsageError
	}

	var sch *model.Schema
	if schemaPath != "" {
		sch, err = schema.ParseFile(schemaPath)
		if err != nil {
			fmt.Fprintf(stderr, "dotenv-vet diff: %v\n", err)
			return model.ExitUsageError
		}
	}

	_, findings := diff.Diff(envA, envB, sch)

	rep := model.Report{
		Command:  "diff",
		Target:   fmt.Sprintf("%s vs %s", fileAPath, fileBPath),
		Findings: findings,
	}
	rep.Finalize(time.Since(start).Milliseconds())

	return emitReport(stdout, stderr, rep, cf)
}

func cmdSecrets(args []string, stdout, stderr io.Writer) int {
	start := time.Now()
	fs := flag.NewFlagSet("secrets", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var target string
	var staged bool
	var cf commonReportFlags

	fs.StringVar(&target, "dir", ".", "Directory or file to scan for secrets")
	fs.BoolVar(&staged, "staged", false, "Scan only staged git changes (git diff --cached)")
	registerReportFlags(fs, &cf)

	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: dotenv-vet secrets [path] [flags]")
		fs.PrintDefaults()
	}

	if err := parseFlags(fs, args); err != nil {
		return handleFlagError(err)
	}

	if fs.NArg() > 1 {
		fmt.Fprintf(stderr, "dotenv-vet secrets: expected at most 1 positional argument, got %d\n", fs.NArg())
		return model.ExitUsageError
	}

	cfg := loadConfig(".")
	applyCommonConfig(fs, cfg, &cf)

	if fs.NArg() == 1 {
		target = fs.Arg(0)
	}

	var findings []model.Finding
	var err error

	secOpts, secErr := cfg.secretOptions()
	if secErr != nil {
		fmt.Fprintf(stderr, "dotenv-vet secrets: %v\n", secErr)
		return model.ExitUsageError
	}

	if staged {
		findings, err = secrets.ScanStagedWithOptions(context.Background(), target, secOpts)
	} else {
		info, statErr := os.Stat(target)
		if statErr != nil {
			fmt.Fprintf(stderr, "dotenv-vet secrets: %v\n", statErr)
			return model.ExitUsageError
		}
		if info.IsDir() {
			findings, err = secrets.ScanDir(context.Background(), target, secOpts)
			if err == nil {
				prefixFindingLocations(findings, target)
			}
		} else {
			findings, err = secrets.ScanFile(target, secOpts)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "dotenv-vet secrets: %v\n", err)
		return model.ExitUsageError
	}

	rep := model.Report{
		Command:  "secrets",
		Target:   target,
		Findings: findings,
	}
	rep.Finalize(time.Since(start).Milliseconds())

	return emitReport(stdout, stderr, rep, cf)
}

func cmdGenExample(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gen-example", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var envPath string
	var schemaPath string
	var outPath string

	fs.StringVar(&envPath, "env", ".env", "Path to source .env file")
	fs.StringVar(&schemaPath, "schema", "", "Optional path to .env.schema")
	fs.StringVar(&outPath, "output", "", "Write generated .env.example to file (default: stdout)")
	fs.StringVar(&outPath, "out", "", "Alias for --output")
	fs.StringVar(&outPath, "o", "", "Shorthand for --output")

	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: dotenv-vet gen-example [file] [flags]")
		fs.PrintDefaults()
	}

	if err := parseFlags(fs, args); err != nil {
		return handleFlagError(err)
	}

	if fs.NArg() > 1 {
		fmt.Fprintf(stderr, "dotenv-vet gen-example: expected at most 1 positional argument, got %d\n", fs.NArg())
		return model.ExitUsageError
	}

	cfg := loadConfig(".")
	if fs.NArg() == 1 {
		envPath = fs.Arg(0)
	} else if !flagWasSet(fs, "env") && cfg.HasEnv {
		envPath = cfg.Env
	}

	envFile, err := dotenv.ParseFile(envPath)
	if err != nil {
		fmt.Fprintf(stderr, "dotenv-vet gen-example: %v\n", err)
		return model.ExitUsageError
	}

	schemaExplicit := flagWasSet(fs, "schema")
	if !schemaExplicit {
		if cfg.HasSchema && fs.NArg() == 0 && fileExists(cfg.Schema) {
			schemaPath = cfg.Schema
		} else {
			candidate := filepath.Join(filepath.Dir(envPath), ".env.schema")
			if fileExists(candidate) {
				schemaPath = candidate
			}
		}
	}

	var sch *model.Schema
	if schemaPath != "" {
		sch, err = schema.ParseFile(schemaPath)
		if err != nil {
			fmt.Fprintf(stderr, "dotenv-vet gen-example: %v\n", err)
			return model.ExitUsageError
		}
	}

	content := gen.GenExample(envFile, sch)
	return writeOutputOrStdout(stdout, stderr, outPath, content)
}

func cmdGenSchema(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gen-schema", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var envPath string
	var outPath string

	fs.StringVar(&envPath, "env", ".env", "Path to source .env file")
	fs.StringVar(&outPath, "output", "", "Write generated .env.schema to file (default: stdout)")
	fs.StringVar(&outPath, "out", "", "Alias for --output")
	fs.StringVar(&outPath, "o", "", "Shorthand for --output")

	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: dotenv-vet gen-schema [file] [flags]")
		fs.PrintDefaults()
	}

	if err := parseFlags(fs, args); err != nil {
		return handleFlagError(err)
	}

	if fs.NArg() > 1 {
		fmt.Fprintf(stderr, "dotenv-vet gen-schema: expected at most 1 positional argument, got %d\n", fs.NArg())
		return model.ExitUsageError
	}

	cfg := loadConfig(".")
	if fs.NArg() == 1 {
		envPath = fs.Arg(0)
	} else if !flagWasSet(fs, "env") && cfg.HasEnv {
		envPath = cfg.Env
	}

	envFile, err := dotenv.ParseFile(envPath)
	if err != nil {
		fmt.Fprintf(stderr, "dotenv-vet gen-schema: %v\n", err)
		return model.ExitUsageError
	}

	content := gen.GenSchema(envFile)
	return writeOutputOrStdout(stdout, stderr, outPath, content)
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var dirPath string
	var force bool

	fs.StringVar(&dirPath, "dir", ".", "Target directory to scaffold config files")
	fs.BoolVar(&force, "force", false, "Overwrite existing .env.schema and .dotenv-vet.toml")

	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: dotenv-vet init [dir] [flags]")
		fs.PrintDefaults()
	}

	if err := parseFlags(fs, args); err != nil {
		return handleFlagError(err)
	}

	if fs.NArg() > 1 {
		fmt.Fprintf(stderr, "dotenv-vet init: expected at most 1 positional argument, got %d\n", fs.NArg())
		return model.ExitUsageError
	}
	if fs.NArg() == 1 {
		dirPath = fs.Arg(0)
	}

	info, err := os.Stat(dirPath)
	if err != nil || !info.IsDir() {
		fmt.Fprintf(stderr, "dotenv-vet init: directory %q does not exist\n", dirPath)
		return model.ExitUsageError
	}

	schemaPath := filepath.Join(dirPath, ".env.schema")
	configPath := filepath.Join(dirPath, ".dotenv-vet.toml")

	if !force && fileExists(schemaPath) && fileExists(configPath) {
		fmt.Fprintf(stderr, "dotenv-vet init: %s and %s already exist (use --force to overwrite)\n", schemaPath, configPath)
		return model.ExitUsageError
	}

	// Build schema content from .env if present, otherwise from source code scan.
	envPath := filepath.Join(dirPath, ".env")
	var schemaContent string
	sourceDesc := "starter template"

	if fileExists(envPath) {
		envFile, err := dotenv.ParseFile(envPath)
		if err != nil {
			fmt.Fprintf(stderr, "dotenv-vet init: failed to parse %s: %v\n", envPath, err)
			return model.ExitUsageError
		}
		schemaContent = gen.GenSchema(envFile)
		sourceDesc = envPath
	} else {
		res, err := codescan.ScanDir(context.Background(), dirPath, codescan.Options{})
		if err == nil && len(res.Refs) > 0 {
			schemaContent = gen.GenSchemaFromRefs(res.Refs)
			sourceDesc = fmt.Sprintf("%d code references", len(res.Refs))
		}
	}

	if strings.TrimSpace(schemaContent) == "" {
		schemaContent = "# Environment schema generated by dotenv-vet init\nAPP_ENV=enum(development,staging,production) default(development)\nPORT=port default(8080)\n"
	} else {
		schemaContent = "# Environment schema generated by dotenv-vet init\n" + schemaContent
	}

	configContent := `# dotenv-vet configuration
env = ".env"
schema = ".env.schema"
strict = false
format = "table"
`

	if force || !fileExists(schemaPath) {
		if err := os.WriteFile(schemaPath, []byte(schemaContent), 0o644); err != nil {
			fmt.Fprintf(stderr, "dotenv-vet init: failed to write %s: %v\n", schemaPath, err)
			return model.ExitUsageError
		}
		fmt.Fprintf(stdout, "created %s (from %s)\n", schemaPath, sourceDesc)
	} else {
		fmt.Fprintf(stdout, "skipped %s (already exists; use --force to overwrite)\n", schemaPath)
	}

	if force || !fileExists(configPath) {
		if err := os.WriteFile(configPath, []byte(configContent), 0o644); err != nil {
			fmt.Fprintf(stderr, "dotenv-vet init: failed to write %s: %v\n", configPath, err)
			return model.ExitUsageError
		}
		fmt.Fprintf(stdout, "created %s\n", configPath)
	} else {
		fmt.Fprintf(stdout, "skipped %s (already exists; use --force to overwrite)\n", configPath)
	}

	return model.ExitOK
}

func envKeyLocations(env *model.EnvFile) map[string]model.Location {
	out := make(map[string]model.Location)
	if env == nil {
		return out
	}
	for k, e := range env.ByKey {
		out[k] = model.Location{File: env.Path, Line: e.Line, Column: e.Column}
	}
	return out
}

func schemaKeyLocations(sch *model.Schema) map[string]model.Location {
	out := make(map[string]model.Location)
	if sch == nil {
		return out
	}
	for k, r := range sch.Rules {
		out[k] = model.Location{File: sch.Path, Line: r.Line}
	}
	return out
}

func applyCommonConfig(fs *flag.FlagSet, cfg fileConfig, cf *commonReportFlags) {
	if cfg.HasStrict && !flagWasSet(fs, "strict") {
		cf.strict = cfg.Strict
	}
	if cfg.HasFormat && !flagWasSet(fs, "format", "f") {
		cf.formatStr = cfg.Format
	}
}

func joinDir(dir, file string) string {
	if file == "" {
		return ""
	}
	cleanDir := filepath.Clean(dir)
	if cleanDir == "" || cleanDir == "." || filepath.IsAbs(file) {
		return filepath.Clean(file)
	}
	return filepath.Clean(filepath.Join(cleanDir, file))
}

func prefixCodeRefs(refs []model.CodeRef, dir string) {
	for i := range refs {
		refs[i].File = joinDir(dir, refs[i].File)
	}
}

func prefixFindingLocations(findings []model.Finding, dir string) {
	for i := range findings {
		findings[i].Location.File = joinDir(dir, findings[i].Location.File)
	}
}
