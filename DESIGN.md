# dotenv-vet — Architecture & Design

> *"go vet for your .env files. Validate schemas, catch secret leaks, and detect env drift in milliseconds."*

`dotenv-vet` (`github.com/azidovex/dotenv-vet`) is a **zero-dependency Go 1.23+ CLI & CI static analysis tool** built exclusively on the Go standard library. It compiles in under a second, ships as a single CGO-free static binary, and runs offline in CI pipelines without external runtime dependencies.

---

## 1. Architecture Overview

`dotenv-vet` is organized into small, composable internal packages that communicate exclusively through the shared domain types in `internal/model`.

```mermaid
flowchart LR
    CLI["cmd/dotenv-vet<br/>(CLI & Subcommands)"]
    ENV["internal/dotenv<br/>.env Parser"]
    SCH["internal/schema<br/>.env.schema Parser & Validator"]
    SCN["internal/codescan<br/>Concurrent Code Scanner"]
    SEC["internal/secrets<br/>Pattern + Entropy Detector"]
    DRF["internal/diff<br/>Env Drift & Diff Engine"]
    GEN["internal/gen<br/>Schema & Example Generators"]
    MOD["internal/model<br/>Shared Types & RedactValue"]
    REP["internal/report<br/>Terminal / JSON / SARIF / JUnit"]

    CLI --> ENV
    CLI --> SCH
    CLI --> SCN
    CLI --> SEC
    CLI --> DRF
    CLI --> GEN
    CLI --> REP

    ENV --> MOD
    SCH --> MOD
    SCN --> MOD
    SEC --> MOD
    DRF --> MOD
    GEN --> MOD
    REP --> MOD
```

### Data Flow for `dotenv-vet check`

```mermaid
sequenceDiagram
    participant User as CLI / CI
    participant Env as dotenv
    participant Sch as schema
    participant Scn as codescan (worker pool)
    participant Sec as secrets
    participant Rep as report

    User->>Env: Parse .env (and optional .env.example)
    Env-->>User: model.EnvFile (entries, duplicates, parse errors)
    User->>Sch: Parse .env.schema & validate EnvFile
    Sch-->>User: []model.Finding (schema/missing)
    par Concurrent Analysis
        User->>Scn: Walk repo with worker pool
        Scn-->>User: []model.CodeRef -> missing/unused Findings
    and
        User->>Sec: Scan EnvFile & tracked files
        Sec-->>User: []model.Finding (redacted secret leaks)
    end
    User->>Rep: Render model.Report (table | json | sarif | junit)
    Rep-->>User: Formatted output + exit code (0 | 1 | 2)
```

### Package Responsibilities

| Package | Responsibility |
|---|---|
| `internal/model` | Shared types (`EnvFile`, `Schema`, `Finding`, `CodeRef`, `DiffItem`, `Report`), exit codes, and centralized `RedactValue`. |
| `internal/dotenv` | Line-aware `.env` lexer/parser with quotes, multiline, escapes, interpolation, duplicate tracking, CRLF, and UTF-8 BOM handling. |
| `internal/schema` | `.env.schema` parser and schema-to-env validator. |
| `internal/codescan` | Concurrent worker-pool source code scanner for Go, JS/TS, Python, Rust, Dockerfile, and YAML with `.gitignore` and safety guards. |
| `internal/secrets` | Regex + Shannon entropy secret detector with strict redaction invariants and `.env.example` placeholder detection. |
| `internal/diff` | Structural drift comparison between two `.env` files (e.g. `.env` vs `.env.example`, staging vs prod) with redacted diffs. |
| `internal/gen` | Schema (`gen-schema`) and sanitized example (`gen-example`) generators from `.env` files and code references. |
| `internal/report` | Pluggable output renderers: ANSI colored terminal table, JSON, SARIF 2.1.0, and JUnit XML. |
| `cmd/dotenv-vet` | Zero-dependency subcommand dispatcher (`check`, `scan`, `diff`, `secrets`, `init`, `gen-example`, `gen-schema`, `version`) using Go's `flag` package and `.dotenv-vet.toml` defaults. |

---

## 2. `.env` Parser Grammar (`internal/dotenv`)

The `.env` parser is a hand-written, streaming/byte-indexed state machine (no regex backtracking) that preserves exact 1-based line and column numbers for every entry and diagnostic.

### Preprocessing
- **UTF-8 BOM**: A leading `\xEF\xBB\xBF` at byte offset 0 is stripped transparently.
- **Line Endings**: Both `\r\n` (CRLF) and `\n` (LF) are normalized without losing accurate line numbering.

### Grammar Summary (EBNF)

```ebnf
file        = { line } ;
line        = ws [ comment | assignment ] newline ;
comment     = "#" { any_char } ;
assignment  = [ "export" ws1 ] key ws "=" ws value ;
key         = [A-Za-z_][A-Za-z0-9_.-]* ;
value       = single_quoted | double_quoted | backtick_quoted | unquoted ;

single_quoted   = "'" { any_char_including_newline_except_single_quote } "'" [ ws comment ] ;
double_quoted   = '"' { escaped_char | any_char_including_newline } '"' [ ws comment ] ;
backtick_quoted = "`" { any_char_including_newline_except_backtick } "`" [ ws comment ] ;
unquoted        = { char_until_unquoted_hash_or_newline } [ ws1 comment ] ;
```

### Semantics & Edge Cases
1. **`export` prefix**: Optional `export ` (with one or more spaces/tabs) is stripped and recorded as `EnvEntry.Exported = true`.
2. **Single quotes (`'...'`)**: Literal raw strings — no escape expansion and no `${VAR}` interpolation. May span multiple lines.
3. **Double quotes (`"..."`)**: Supports standard escapes (`\n`, `\r`, `\t`, `\"`, `\\`, `\$`), multiline content, and variable interpolation.
4. **Backtick quotes (`` `...` ``)**: Literal raw strings (no escape expansion, no interpolation), useful for values containing both single and double quotes. May span multiple lines.
5. **Unquoted values**: Leading/trailing whitespace is trimmed. Inline comments start at `#` preceded by at least one whitespace character (`FOO=bar # comment` -> `bar`, whereas `FOO=bar#baz` -> `bar#baz`). Supports variable interpolation.
6. **Variable interpolation**:
   - `${VAR}` and `$VAR` expand against previously defined entries in the same `.env` file (and optionally process environment when enabled).
   - Default/fallback forms: `${VAR:-default}` (if unset or empty) and `${VAR-default}` (if unset).
   - Escaped `\${VAR}` in double-quoted strings remains literal `${VAR}`.
   - Self-referential or cyclic references (`A=${B}`, `B=${A}`) are detected with a visited set and reported as a `ParseError` rather than looping infinitely.
7. **Duplicate keys**: All occurrences are preserved in `EnvFile.Entries`, `EnvFile.ByKey` uses last-write-wins semantics (matching shell/dotenv runtime behavior), and `EnvFile.Duplicates[key]` records all line numbers so `dotenv-vet` emits a warning.
8. **Malformed lines**: Unterminated quotes, missing `=`, or invalid key identifiers produce structured `model.ParseError` entries with exact `Line` and `Column` while continuing to parse subsequent lines.

---

## 3. `.env.schema` Grammar (`internal/schema`)

`.env.schema` uses a clean, human-readable, diff-friendly line format inspired by `.env` itself so teams can maintain it right next to `.env.example`.

### Syntax Example

```ini
# PostgreSQL connection string
DATABASE_URL=url required secret
PORT=port default(8080) min=1024 max=65535
LOG_LEVEL=enum(debug,info,warn,error) default(info)
MAX_RETRIES=int min=0 max=10 default(3)
RATE_LIMIT=float min=0.1 max=1000.0
ENABLE_METRICS=bool default(false)
SUPPORT_EMAIL=email required
API_KEY=regex(^sk_[a-zA-Z0-9]{24,}$) required secret
APP_NAME=string min=1 max=64 required
```

### Grammar (EBNF)

```ebnf
schema_file = { comment_line | blank_line | rule_line } ;
comment_line = ws "#" text newline ;
rule_line   = key ws "=" ws type_spec { ws1 modifier } [ ws "#" inline_comment ] newline ;

type_spec   = "string"
            | "int"
            | "float"
            | "bool"
            | "url"
            | "email"
            | "port"
            | "enum(" value_list ")"
            | "regex(" pattern ")" ;

modifier    = "required"
            | "secret"
            | "default(" default_val ")"
            | "min=" number
            | "max=" number ;
```

### Validation Rules
- **`string`**: Any UTF-8 string. `min`/`max` constrain rune length.
- **`int`**: Base-10 signed 64-bit integer (`strconv.ParseInt`). `min`/`max` constrain numeric value.
- **`float`**: 64-bit IEEE-754 float (`strconv.ParseFloat`, rejecting `NaN`/`Inf`). `min`/`max` constrain numeric value.
- **`bool`**: Case-insensitive `true`, `false`, `1`, `0`, `yes`, `no`, `on`, `off`.
- **`url`**: Parsed via `net/url.Parse`; requires non-empty scheme (`http`, `https`, `postgres`, `redis`, `amqp`, etc.) and non-empty host (or opaque path for valid non-host schemes).
- **`email`**: Validated via `net/mail.ParseAddress` plus domain dot check (no display name, single bare address).
- **`port`**: Integer in `[1, 65535]`, further bounded by optional `min`/`max`.
- **`enum(a,b,c)`**: Exact match against comma-separated allowed values.
- **`regex(pattern)`**: Compiled via Go's linear-time RE2 `regexp.Compile` (immune to ReDoS).
- **`required`**: Variable must exist and have a non-empty value (unless `default(...)` is set, in which case missing/empty emits an informational/warning note rather than an error, or satisfied by default).
- **`secret`**: Marks the field as sensitive; triggers stricter checks (e.g., must not have a real credential in `.env.example`, value always redacted in any schema validation error).
- **Comments**: Immediately preceding `# ...` comment lines (or trailing `# ...`) attach to `FieldRule.Description`.

---

## 4. Concurrent Code Scanner (`internal/codescan`)

The code scanner discovers environment variable references across a repository to detect:
- **Missing vars** (`CategoryMissing`): referenced in code, absent from `.env` / `.env.schema`.
- **Unused vars** (`CategoryUnused`): declared in `.env`, never referenced in code.

### Worker-Pool Design

```mermaid
flowchart LR
    W["Directory Walker<br/>(filepath.WalkDir + .gitignore)"] -->|"file path chan<br/>(buffered 256)"| P1["Worker 1"]
    W --> P2["Worker 2"]
    W --> PN["Worker N<br/>(min(NumCPU, 8))"]
    P1 -->|"[]CodeRef chan"| M["Aggregator<br/>(deterministic sort by File, Line, Key)"]
    P2 --> M
    PN --> M
```

- **Bounded concurrency**: Spawns `N = runtime.GOMAXPROCS(0)` (capped at 8, configurable via `--workers`) goroutines reading file paths from a buffered channel.
- **Deterministic output**: Results are sorted by `(File, Line, Key)` after all workers complete so CI diffs and snapshots are 100% reproducible.
- **Context cancellation**: Respects `context.Context` for clean shutdown on timeouts or `SIGINT`.

### Language Extractors

| Language | File Extensions / Names | Matched Patterns |
|---|---|---|
| **Go** | `.go` | `os.Getenv("KEY")`, `os.LookupEnv("KEY")`, `syscall.Getenv("KEY")`, `viper.Get*("KEY")` |
| **JS / TS** | `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs` | `process.env.KEY`, `process.env["KEY"]`, `process.env['KEY']`, `import.meta.env.KEY`, `Deno.env.get("KEY")`, `Bun.env.KEY` |
| **Python** | `.py` | `os.environ["KEY"]`, `os.environ.get("KEY")`, `os.getenv("KEY")` |
| **Rust** | `.rs` | `std::env::var("KEY")`, `env::var("KEY")`, `env::var_os("KEY")`, `env!("KEY")`, `option_env!("KEY")` |
| **Dockerfile** | `Dockerfile`, `Dockerfile.*`, `*.dockerfile` | `ENV KEY=...`, `ARG KEY=...`, `${KEY}` |
| **YAML** | `.yml`, `.yaml` | `${KEY}`, `${KEY:-default}`, `$KEY` |

### Safety & DoS Guards
1. **Default ignored directories**: `.git`, `node_modules`, `vendor`, `dist`, `build`, `target`, `.venv`, `__pycache__`, `.next`, `.cache`.
2. **`.gitignore` support**: Parses root and nested `.gitignore` files (supporting glob patterns, directory-only `/` patterns, and `!` negations) so untracked artifacts are skipped.
3. **Symlink guard**: `filepath.WalkDir` does not follow symlinks; symlink entries (`d.Type()&os.ModeSymlink != 0`) are skipped to prevent infinite directory cycles and escaping the repository root.
4. **Binary file detection**: Reads the first 512 bytes; if a NUL byte (`0x00`) is present, the file is skipped immediately.
5. **5 MB file size limit**: Files larger than `5 * 1024 * 1024` bytes are skipped with an optional debug/info note to prevent memory exhaustion on vendored bundles or dumps.

---

## 5. Secret Detection & Strict Redaction Invariants (`internal/secrets`)

### Detection Layers
1. **High-precision provider regexes** (compiled with Go's linear-time RE2):
   - AWS Access Key ID (`AKIA[0-9A-Z]{16}`) & AWS Secret Access Key (context-aware)
   - GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`)
   - Stripe live/test keys (`sk_live_`, `rk_live_`, `pk_live_`)
   - OpenAI / Anthropic API keys (`sk-proj-`, `sk-ant-`, `sk-[a-zA-Z0-9]{48}`)
   - Slack tokens (`xox[baprs]-`) and Slack webhooks
   - Google Cloud / Firebase API keys (`AIza[0-9A-Za-z\-_]{35}`)
   - Private key headers (`-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`)
   - Database URLs with embedded passwords (`(postgres|mysql|mongodb|redis)://[^:]+:[^@]+@`)
   - JWT tokens (`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)
   - Generic high-risk key names (`*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `*_API_KEY`, `PRIVATE_KEY`) with non-placeholder values.
2. **Shannon Entropy analysis**:
   - Computed in bits per character: $H(X) = -\sum p(x) \log_2 p(x)$.
   - Applied to values of length $\ge 16$ that are not URLs, file paths, UUIDs, or known placeholders (`changeme`, `your_api_key_here`, `xxx`, `example`, `placeholder`, `<...>`).
   - Thresholds: $H \ge 4.5$ for hex/base64-like strings on sensitive key names, or $H \ge 5.0$ for arbitrary keys.
3. **Inline suppression**: `# dotenv-vet:ignore` or `# dotenv-vet:ignore-secret` on a line suppresses false positives with an audit trail.

### Strict Redaction Invariants

> **SECURITY INVARIANT**: Raw secret values MUST NEVER appear in stdout, stderr, JSON, SARIF, JUnit XML, error messages, or log output.

Enforced structurally by:
1. `model.EnvEntry.Value` and `model.EnvEntry.RawValue` carry `json:"-"` tags so accidental `json.Marshal` cannot serialize them.
2. All user-facing snippets pass through `model.RedactValue(s string) string`:
   - `len == 0` -> `""`
   - `1 <= len <= 8` -> `"***"` (0 runes exposed)
   - `len >= 9` -> exposes at most `min(5, len/4)` runes split across prefix + `"***"` + suffix (never > 5 runes and never > 25% of the secret).
   - Control characters (`\r`, `\n`, `\t`, etc.) in exposed slices are replaced with `?`.
3. Unit and integration tests assert that known fixture secrets never appear as substrings anywhere in rendered terminal, JSON, SARIF, or JUnit outputs.

---

## 6. Reporting Formats & Exit Codes (`internal/report`)

### Formats (`--format` / `-f`)
- **`table` (default)**: Clean, aligned terminal report grouped by file/severity with ANSI colors (auto-disabled when stdout is not a TTY or `NO_COLOR=1` is set). Includes rule ID, severity badge, location, message, redacted snippet, and actionable hint.
- **`json`**: Machine-readable serialization of `model.Report` with stable field names.
- **`sarif`**: [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) JSON for native GitHub Code Scanning / GitLab / VS Code integration (`runs[0].tool.driver.rules` + `runs[0].results` with `physicalLocation`).
- **`junit`**: JUnit XML (`<testsuites><testsuite><testcase><failure>`) for Jenkins, CircleCI, GitLab CI, and Azure DevOps test dashboards.

### Exit Codes
| Code | Constant | Meaning |
|---|---|---|
| `0` | `model.ExitOK` | All checks passed (no errors; no warnings if `--strict` is set). |
| `1` | `model.ExitFindings` | One or more error findings (including schema syntax errors `SCH000`, or warnings under `--strict`). |
| `2` | `model.ExitUsageError` | Invalid flags, wrong argument count, unreadable/missing target files, or write error. |

---

## 7. Tradeoffs & Rejected Alternatives

| Decision | Chosen Approach | Rejected Alternative | Rationale |
|---|---|---|---|
| **CLI Framework** | Go stdlib `flag.FlagSet` per subcommand | `spf13/cobra` + `pflag` | Zero external dependencies keeps binary small (~3 MB), builds instant, avoids transitive CVEs, and gives full control over help text and exit codes. |
| **Code Scanner** | Hand-tuned RE2 regexes per language | `tree-sitter` (CGO) | `tree-sitter` requires CGO and C toolchains, breaking cross-compilation (`GOOS`/`GOARCH`) and static binaries. Env var lookups follow highly regular idioms across Go/JS/Python/Rust/Docker/YAML, so RE2 achieves >98% recall at ~10x the speed with zero CGO. |
| **Schema Format** | Custom `.env.schema` DSL | JSON Schema / YAML | JSON Schema is verbose and noisy in PR diffs; YAML requires an external parser dependency. A `.env`-like DSL is concise, readable by every developer, and trivial to parse with stdlib only. |
| **Secret Engine** | Curated RE2 patterns + Shannon entropy | External ML / gitleaks library | Keeps zero dependencies, deterministic offline execution, and predictable sub-10ms latency with low false positives. |
| **Concurrency** | Bounded goroutine worker pool (`<=8`) | Unbounded goroutines per file | Prevents file descriptor exhaustion (`EMFILE`) and memory spikes on monorepos with 50k+ files. |
