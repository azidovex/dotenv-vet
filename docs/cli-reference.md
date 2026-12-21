# CLI Reference

`dotenv-vet` uses zero-dependency subcommands built on Go's standard `flag` package. Flags may appear either before or after positional arguments (use `--` to terminate flag parsing).

```text
dotenv-vet <command> [flags] [args]
```

---

## Configuration File (`.dotenv-vet.toml`)

If a `.dotenv-vet.toml` file exists in the current working directory (scaffolded by `dotenv-vet init`), `dotenv-vet` loads its values as defaults, which any explicit CLI flag overrides:

```toml
# dotenv-vet configuration
env = ".env"
schema = ".env.schema"
strict = false
format = "table"

# Optional: extra RE2 secret patterns (reported as secret/custom-pattern, values redacted)
custom_patterns = [
  '\bacme_[A-Za-z0-9]{12}\b',
]
# Optional: suppress secret findings for these keys (exact or glob)
allowlist_keys = ["PUBLIC_BUILD_ID"]
# Optional: skip secret scanning for these files (exact path, glob, or "dir/**")
allowlist_paths = ["fixtures/**"]
```

`custom_patterns`, `allowlist_keys` and `allowlist_paths` apply to `dotenv-vet check` and `dotenv-vet secrets` (including `--staged`). An invalid regular expression or a malformed array exits with code `2`.

---

## Subcommands

### `check`

Validate a `.env` file against `.env.schema`, check for syntax errors, duplicate keys, and leaked secrets, and optionally compare with `.env.example` or scan source code.

```bash
dotenv-vet check [file] [flags]
```

| Flag | Default | Description |
|---|---|---|
| `[file]` *(positional)* | `.env` | Optional positional path to the `.env` file (overrides `--env`) |
| `--env` | `.env` | Path to the `.env` file to validate |
| `--schema` | *(auto-detect)* | Path to `.env.schema` (auto-detects `.env.schema` next to `.env` if omitted) |
| `--example` | `""` | Optional path to `.env.example` for drift checking |
| `--dir` | `""` | Optional root directory to also run source code scanning (disabled unless set) |
| `--allow-duplicates` | `false` | Allow duplicate keys in `.env` without emitting a warning |
| `--strict` | `false` | Fail with exit code `1` on warnings as well as errors (also flags unknown keys not in `.env.schema`) |
| `--format`, `-f` | `table` | Output format: `table`, `json`, `sarif`, or `junit` |
| `--output`, `--out`, `-o` | *(stdout)* | Write report to a file instead of stdout |
| `--no-color` | `false` | Disable ANSI colors in terminal output |

---

### `scan`

Scan source files across a directory for environment variable references and cross-check them against `.env` and `.env.schema`.

```bash
dotenv-vet scan [dir] [flags]
```

| Flag | Default | Description |
|---|---|---|
| `[dir]` *(positional)* | `.` | Optional positional root directory to scan (overrides `--dir`) |
| `--dir` | `.` | Root directory to scan |
| `--env` | `<dir>/.env` | Path to `.env` file |
| `--schema` | `<dir>/.env.schema` | Path to `.env.schema` |
| `--ignore` | `""` | Comma-separated environment variable names to ignore in addition to built-in system defaults |
| `--workers` | `0` *(auto)* | Bounded worker-pool concurrency (`0` = `min(NumCPU, 8)`) |
| `--strict` | `false` | Fail with exit code `1` on warnings (such as unused keys) as well as errors |
| `--format`, `-f` | `table` | Output format: `table`, `json`, `sarif`, or `junit` |
| `--output`, `--out`, `-o` | *(stdout)* | Write report to a file instead of stdout |
| `--no-color` | `false` | Disable ANSI colors |

Supported languages: **Go**, **JavaScript / TypeScript** (`process.env`, `import.meta.env`, `Deno.env`, `Bun.env`), **Python**, **Rust**, **Dockerfile**, and **YAML** (`${KEY}`, `${KEY:-default}`, `$KEY`).

---

### `diff`

Compare two `.env` files for structural drift, missing keys, empty required values, and value differences (with secret values automatically redacted).

```bash
dotenv-vet diff <fileA> <fileB> [flags]
```

| Flag | Default | Description |
|---|---|---|
| `<fileA> <fileB>` *(positional)* | *(required)* | Two `.env` files to compare |
| `--schema` | `""` | Optional `.env.schema` used to identify `required` and `secret` fields |
| `--strict` | `false` | Fail with exit code `1` on warnings as well as errors |
| `--format`, `-f` | `table` | Output format: `table`, `json`, `sarif`, or `junit` |
| `--output`, `--out`, `-o` | *(stdout)* | Write report to a file instead of stdout |
| `--no-color` | `false` | Disable ANSI colors |

Example:

```bash
dotenv-vet diff .env .env.example
dotenv-vet diff --schema .env.schema .env.staging .env.production
```

---

### `secrets`

Scan a file, directory, or staged git changes for leaked credentials, provider API tokens, private keys, database URLs with passwords, and high-entropy secrets.

```bash
dotenv-vet secrets [path] [flags]
```

| Flag | Default | Description |
|---|---|---|
| `[path]` *(positional)* | `.` | Optional positional file or directory path to scan (overrides `--dir`) |
| `--dir` | `.` | Directory or file to scan for secrets |
| `--staged` | `false` | Scan only staged git changes (`git diff --cached`) |
| `--strict` | `false` | Fail with exit code `1` on warnings as well as errors |
| `--format`, `-f` | `table` | Output format: `table`, `json`, `sarif`, or `junit` |
| `--output`, `--out`, `-o` | *(stdout)* | Write report to a file instead of stdout |
| `--no-color` | `false` | Disable ANSI colors |

---

### `init`

Scaffold `.env.schema` (inferred from `.env` if present, otherwise from source code references or a starter template) and `.dotenv-vet.toml` in the target directory.

```bash
dotenv-vet init [dir] [flags]
```

| Flag | Default | Description |
|---|---|---|
| `[dir]` *(positional)* | `.` | Optional positional target directory (overrides `--dir`) |
| `--dir` | `.` | Target directory to scaffold config files |
| `--force` | `false` | Overwrite existing `.env.schema` and `.dotenv-vet.toml` |

---

### `gen-example`

Generate a sanitized `.env.example` from an existing `.env` file (and optional `.env.schema`), replacing all `secret`-marked or sensitive values with safe placeholders while preserving comments and key order.

```bash
dotenv-vet gen-example [file] [flags]
```

| Flag | Default | Description |
|---|---|---|
| `[file]` *(positional)* | `.env` | Optional positional source `.env` file (overrides `--env`) |
| `--env` | `.env` | Path to source `.env` file |
| `--schema` | *(auto-detect)* | Optional path to `.env.schema` (auto-detects `.env.schema` next to `.env`) |
| `--output`, `--out`, `-o` | *(stdout)* | Write generated `.env.example` to a file instead of stdout |

---

### `gen-schema`

Infer and output a typed `.env.schema` from an existing `.env` file.

```bash
dotenv-vet gen-schema [file] [flags]
```

| Flag | Default | Description |
|---|---|---|
| `[file]` *(positional)* | `.env` | Optional positional source `.env` file (overrides `--env`) |
| `--env` | `.env` | Path to source `.env` file |
| `--output`, `--out`, `-o` | *(stdout)* | Write generated `.env.schema` to a file instead of stdout |

---

### `version`

Print the installed `dotenv-vet` version (`-v` and `--version` are also supported).

```bash
dotenv-vet version
```

---

## Output Formats

| Format | Flag | Best For |
|---|---|---|
| **Terminal Table** | `--format table` (default) | Local development and CI logs. Respects `NO_COLOR=1`, `--no-color`, and non-TTY detection. |
| **JSON** | `--format json` | Custom scripts, dashboards, and `jq` pipelines. Serializes `model.Report` with stable field names (`summary.passed` reflects `--strict`). |
| **SARIF 2.1.0** | `--format sarif` | GitHub Code Scanning, GitLab SAST, and VS Code SARIF Viewer (repo-relative `artifactLocation.uri`). |
| **JUnit XML** | `--format junit` | Jenkins, CircleCI, GitLab CI, and Azure DevOps test result tabs (warnings emit `<failure>` only when `--strict` is set). |

---

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | All checks passed (no error findings; and no warnings when `--strict` is enabled). |
| `1` | One or more error findings—including schema syntax errors (`SCH000`), validation failures, undefined code references, secret leaks, or drift errors—or warnings under `--strict`. |
| `2` | Usage or I/O error: invalid CLI flags, wrong argument count, missing/unreadable target file, or write failure. |
