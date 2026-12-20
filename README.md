<p align="center">
  <img src="assets/logo.svg" alt="dotenv-vet logo" width="140" />
</p>

<h1 align="center">dotenv-vet</h1>

<p align="center">
  <strong><code>go vet</code> for your <code>.env</code> files. Validate schemas, catch secret leaks, and detect env drift in milliseconds.</strong>
</p>

<p align="center">
  <a href="https://github.com/azidovex/dotenv-vet/actions/workflows/ci.yml">
    <img src="https://github.com/azidovex/dotenv-vet/actions/workflows/ci.yml/badge.svg" alt="CI" />
  </a>
  <a href="https://go.dev/">
    <img src="https://img.shields.io/badge/Go-1.23%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.23+" />
  </a>
  <a href="https://github.com/azidovex/dotenv-vet">
    <img src="https://img.shields.io/badge/coverage-92.1%25-10B981" alt="Coverage 92.1%" />
  </a>
  <a href="https://github.com/azidovex/dotenv-vet/releases/tag/v0.1.0">
    <img src="https://img.shields.io/badge/release-v0.1.0-0F766E" alt="Release v0.1.0" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" />
  </a>
  <a href="https://github.com/azidovex/dotenv-vet/stargazers">
    <img src="https://img.shields.io/github/stars/azidovex/dotenv-vet?style=flat" alt="GitHub Stars" />
  </a>
</p>

<p align="center">
  <img src="assets/demo.gif" alt="dotenv-vet live CLI demo" width="900" />
</p>

---

## The 30-Second Pitch

Every engineering team has been burned by `.env` files:

1. **The Friday Deploy Crash** — Someone pushes `os.Getenv("STRIPE_WEBHOOK_SECRET")` or typos `process.env.REDIS_URLL`, CI is green, and production crashes on startup.
2. **The Silent Misconfiguration** — `PORT=not-a-port`, `MAX_RETRIES=99`, or `APP_ENV=prod` instead of `production` slips past code review.
3. **The Accidental Secret Leak** — A database URL with an embedded password or a high-entropy JWT secret gets copied into `.env.example` and pushed to GitHub.
4. **The Onboarding Tax** — `.env.example` is six months out of date and full of dead `LEGACY_UNUSED_FLAG` keys nobody dares to delete.

**`dotenv-vet`** stops all four in a single **zero-dependency Go static binary** (`CGO_ENABLED=0`) that runs in milliseconds locally, in pre-commit hooks, and in CI with native **SARIF 2.1.0** GitHub Code Scanning and **JUnit XML** reports—while **guaranteeing raw secret values are never printed** to stdout, stderr, JSON, SARIF, or JUnit.

---

## Quick Install

### Go Install (Go 1.23+)

```bash
go install github.com/azidovex/dotenv-vet/cmd/dotenv-vet@latest
```

### Build from Source

```bash
git clone https://github.com/azidovex/dotenv-vet.git
cd dotenv-vet
go build -trimpath -o dotenv-vet ./cmd/dotenv-vet
```

### Prebuilt Binaries

Download static `CGO_ENABLED=0` binaries for Linux (`amd64`/`arm64`), macOS (`amd64`/`arm64`), and Windows (`amd64`) from [GitHub Releases](https://github.com/azidovex/dotenv-vet/releases).

### GitHub Action

```yaml
- uses: azidovex/dotenv-vet@v0.1.0
  with:
    command: check
    env-file: .env.example
    schema-file: .env.schema
```

### Pre-commit Hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/azidovex/dotenv-vet
    rev: v0.1.0
    hooks:
      - id: dotenv-vet-check
        # args: ["--env", ".env.example"]  # if .env is gitignored
      - id: dotenv-vet-secrets
```

---

## Quickstart (< 30 Seconds)

Try `dotenv-vet` immediately against the included [`examples/broken-app`](examples/broken-app) and [`examples/clean-app`](examples/clean-app) fixtures (steps 1–4 intentionally exit `1` on `examples/broken-app` to demonstrate findings):

```bash
# Build once (or replace ./dotenv-vet with `go run ./cmd/dotenv-vet`)
go build -o dotenv-vet ./cmd/dotenv-vet

# 1. Validate .env against .env.schema (catches enum, port, required, range, email errors)
./dotenv-vet check examples/broken-app/.env

# 2. Scan Go/TS/Python/Rust/Docker/YAML code for undefined & unused env vars (with typo hints)
./dotenv-vet scan examples/broken-app

# 3. Catch leaked secrets & high-entropy tokens (all values strictly redacted)
./dotenv-vet secrets examples/broken-app

# 4. Diff two .env files with automatic redaction
./dotenv-vet diff examples/broken-app/.env examples/broken-app/.env.example --schema examples/broken-app/.env.schema

# 5. Generate a sanitized .env.example or infer a typed .env.schema
./dotenv-vet gen-example examples/clean-app/.env
./dotenv-vet gen-schema examples/clean-app/.env

# 6. Verify a clean repo passes 100%
./dotenv-vet check examples/clean-app/.env
```

> **Exit codes:** `0` = clean pass · `1` = findings/violations (including warnings under `--strict`) · `2` = usage, config, or I/O error.

---

## What It Catches

| Check | Command | Rules & Signals |
|---|---|---|
| **Typed Schema Validation** | `dotenv-vet check` | Missing required keys (`SCH001`), invalid types (`SCH002`), out-of-range `min`/`max` (`SCH003`), enum mismatch (`SCH004`), RE2 regex mismatch (`SCH005`), unknown keys under `--strict` (`SCH006`), duplicate keys (`ENV002`/`SCH007`), parse & interpolation errors (`ENV001`) |
| **Undefined Code Vars** | `dotenv-vet scan` | Env vars read in Go, JS/TS, Python, Rust, Dockerfile, or YAML missing from `.env` and `.env.schema` (`code/undefined-env`) — with **Levenshtein typo suggestions** |
| **Unused Env Keys** | `dotenv-vet scan` | Dead keys declared in `.env` that are never referenced anywhere in source code (`code/unused-env`) |
| **Secret Leaks** | `dotenv-vet secrets` | AWS, GitHub, Stripe, OpenAI/Anthropic, Slack, GCP, JWT, PEM private keys, DB URLs with passwords, and Shannon entropy anomalies — **strictly redacted** |
| **Environment Drift** | `dotenv-vet diff` | Missing keys (`DRF001`/`DRF002`), empty required values (`DRF003`), and value mismatches (`DRF004`) across `.env`, `.env.example`, staging, and prod |

### Real CLI Output on `examples/broken-app`

#### `dotenv-vet check examples/broken-app/.env`

```text
LOCATION                      SEV    RULE    MESSAGE
------------------------------------------------------------
examples/broken-app/.env:2:1  ERROR  SCH004  key "APP_ENV" value is not one of the allowed enum values (development, staging, production)
    value: APP_ENV=***
    hint: Set APP_ENV to one of: development, staging, production.
examples/broken-app/.env:3:1  ERROR  SCH002  key "PORT" must be a valid TCP/UDP port (integer between 1 and 65535)
    value: PORT=n***t
    hint: Set PORT to a port number between 1 and 65535 (e.g. 8080).
examples/broken-app/.env      ERROR  SCH001  missing required key "DATABASE_URL"
    hint: Provide a non-empty url value for DATABASE_URL.
examples/broken-app/.env:6:1  ERROR  SCH003  key "MAX_RETRIES" value exceeds maximum (10)
    value: MAX_RETRIES=***
    hint: Ensure MAX_RETRIES value is at most 10.
examples/broken-app/.env:7:1  ERROR  SCH002  key "ADMIN_EMAIL" must be a valid email address
    value: ADMIN_EMAIL=no***l
    hint: Set ADMIN_EMAIL to a valid email address (e.g. user@example.com).

 FAIL  dotenv-vet check (examples/broken-app/.env) — 5 error(s), 0 warning(s), 0 info (1ms)
```

<details>
<summary><strong><code>dotenv-vet scan examples/broken-app</code></strong> — undefined vars, Levenshtein typo hints & unused keys</summary>

```text
LOCATION                         SEV    RULE                MESSAGE
---------------------------------------------------------------------------
examples/broken-app/app.go:17    ERROR  code/undefined-env  environment variable "STRIPE_WEBHOOK_SECRET" is referenced in code (os.Getenv("STRIPE_WEBHOOK_SECRET")) but not defined in .env or .env.schema
    hint: Add STRIPE_WEBHOOK_SECRET to .env and .env.schema, or ignore it if supplied externally.
examples/broken-app/server.ts:4  ERROR  code/undefined-env  environment variable "REDIS_URLL" is referenced in code (process.env.REDIS_URLL) but not defined in .env or .env.schema
    hint: Did you mean "REDIS_URL"? Otherwise add REDIS_URLL to .env and .env.schema.
examples/broken-app/.env:4:1     WARN   code/unused-env     environment variable "REDIS_URL" is declared in .env but never referenced in source code
    hint: Remove the unused variable or confirm it is consumed by an external runtime.
examples/broken-app/.env:8:1     WARN   code/unused-env     environment variable "LEGACY_UNUSED_FLAG" is declared in .env but never referenced in source code
    hint: Remove the unused variable or confirm it is consumed by an external runtime.

 FAIL  dotenv-vet scan (examples/broken-app) — 2 error(s), 2 warning(s), 0 info (6ms)
```

</details>

<details>
<summary><strong><code>dotenv-vet secrets examples/broken-app</code></strong> — DB URL password, high-entropy token & AWS key (all redacted)</summary>

```text
LOCATION                            SEV    RULE                   MESSAGE
---------------------------------------------------------------------------------
examples/broken-app/.env.example:5  ERROR  secret/database-url    database URL contains an embedded password
    value: DATABASE_URL=postgres://admin:S3***9!@prod-db.internal:5432/app
    hint: Remove credentials from connection URLs in tracked files or use placeholder values.
examples/broken-app/.env.example:6  ERROR  secret/high-entropy    high-entropy secret detected for key "JWT_SECRET" (entropy=3.93)
    value: JWT_SECRET=a9f***a6
    hint: Replace with a placeholder value or add '# dotenv-vet:ignore-secret' if this is intentionally non-sensitive.
examples/broken-app/.env.example:7  ERROR  secret/aws-access-key  potential AWS Access Key ID detected
    value: AWS_ACCESS_KEY_ID=AKI***LE
    hint: Rotate the AWS access key and load credentials via IAM roles or a secret manager.

 FAIL  dotenv-vet secrets (examples/broken-app) — 3 error(s), 0 warning(s), 0 info (3ms)
```

</details>

#### `dotenv-vet check examples/clean-app/.env`

```text
 PASS  dotenv-vet check (examples/clean-app/.env) — 0 error(s), 0 warning(s), 0 info (1ms)
```

---

## `.env.schema` Syntax Reference

`.env.schema` uses a clean, PR-diff-friendly `KEY=type modifiers...` format right next to `.env.example`:

```ini
# Application configuration schema
APP_ENV=enum(development,staging,production) required
PORT=port default(8080) min=1024 max=65535
DATABASE_URL=url required secret
API_KEY=regex(^sk_[a-zA-Z0-9]{24,}$) required secret
DEBUG=bool default(false)
MAX_WORKERS=int min=1 max=64 default(4)
RATE_LIMIT=float min=0.1 max=1000.0
SUPPORT_EMAIL=email required
```

| Type / Modifier | Description |
|---|---|
| `string`, `int`, `float`, `bool` | Core primitives (`bool` accepts `true`/`false`/`1`/`0`/`yes`/`no`/`on`/`off`) |
| `port`, `url`, `email` | Domain validators (`port` ∈ `[1, 65535]`, `url` scheme+host, RFC 5322 `email`) |
| `enum(a,b,c)` | Exact membership against comma-separated allowed values |
| `regex(pattern)` | Linear-time Go RE2 regular expression (immune to ReDoS) |
| `required` | Must be present and non-empty in `.env` |
| `default(val)` | Fallback value used for validation and `gen-example` |
| `min=N`, `max=N` | Numeric bounds (`int`, `float`, `port`) or Unicode rune length (`string`) |
| `secret` | Enforces redaction in diagnostics/diffs and safe placeholder substitution in `gen-example` |

Bootstrap one automatically with `dotenv-vet init` (which also creates `.dotenv-vet.toml` for project defaults) or `dotenv-vet gen-schema .env`. Full grammar in [docs/schema-reference.md](docs/schema-reference.md).

---

## Honest Comparison

| Capability | `dotenv-vet` | `dotenv-linter` | `t3-env` | `gitleaks` | Manual scripts |
|---|:---:|:---:|:---:|:---:|:---:|
| **Typed `.env.schema` validation** | Yes | No (formatting/syntax) | Yes (TS/Zod runtime) | No | Ad-hoc |
| **Multi-language code usage scan** | Yes (Go, JS/TS, Py, Rust, Docker, YAML) | No | TS/JS only | No | Fragile |
| **Secret leak detection** | Yes (curated RE2 + entropy) | No | No | Yes (deep git history & 150+ rules) | No |
| **Env drift diff (`diff`)** | Yes (auto-redacted) | Compare keys only | No | No | Manual |
| **SARIF 2.1.0 + JUnit XML** | Yes | No | No | Yes (SARIF & JUnit) | No |
| **Runtime validation in app** | No (CLI / CI static analysis) | No | Yes (in-process) | No | Custom |
| **Zero external dependencies** | Yes (Go stdlib only) | Rust binary | Node/Zod deps | Go binary (many deps) | Shell |

> **When to combine tools:** `dotenv-vet` pairs well with **`gitleaks`** (for full historical git commit archaeology across 150+ provider rules) and **`t3-env`** (for runtime TypeScript type inference inside Next.js/Node apps). `dotenv-vet` owns the static `.env` contract, cross-language code drift, env-to-env diffing, and fast pre-commit/CI guardrails in one binary.

---

## CI / GitHub Actions + SARIF Code Scanning

Drop this into `.github/workflows/dotenv-vet.yml` to get **GitHub Code Scanning alerts**, **Job Summaries**, and optional **PR comments**:

```yaml
name: Env & Secret Hygiene

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  dotenv-vet:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Validate .env.example against .env.schema
        uses: azidovex/dotenv-vet@v0.1.0
        with:
          command: check
          env-file: .env.example
          schema-file: .env.schema
          strict: "true"
          upload-sarif: "true"
          comment-pr: "true"

      - name: Scan repository for leaked secrets
        if: always()
        uses: azidovex/dotenv-vet@v0.1.0
        with:
          command: secrets
          path: .
          upload-sarif: "true"
```

See [docs/ci-integration.md](docs/ci-integration.md) for JUnit XML, GitLab CI, and pre-commit setup.

---

## Architecture

```mermaid
flowchart LR
    CLI["cmd/dotenv-vet<br/>CLI, Flags & .dotenv-vet.toml"]
    ENV["internal/dotenv<br/>.env Parser"]
    SCH["internal/schema<br/>Schema Parser & Validator"]
    SCN["internal/codescan<br/>Concurrent Worker-Pool Scanner"]
    SEC["internal/secrets<br/>RE2 + Shannon Entropy Engine"]
    DRF["internal/diff<br/>Redacted Drift Engine"]
    GEN["internal/gen<br/>gen-schema & gen-example"]
    MOD["internal/model<br/>Domain Types & RedactValue"]
    REP["internal/report<br/>Table / JSON / SARIF / JUnit"]

    CLI --> ENV & SCH & SCN & SEC & DRF & GEN & REP
    GEN --> SEC
    ENV & SCH & SCN & SEC & DRF & GEN & REP --> MOD
```

Read the full architecture, grammar, and security design in [DESIGN.md](DESIGN.md).

---

## Benchmarks

Measured with Go's built-in benchmarking harness on `go1.24.13 linux/amd64` (`Intel(R) Core(TM) i5-2450M CPU @ 2.50GHz`, 4 CPUs):

| Benchmark | Workload | Time / op | Throughput | Bytes / op | Allocs / op |
|---|---|---:|---:|---:|---:|
| `BenchmarkScan1000Files-4` | 1,000 multi-lang source files + 500 env keys | **184.95 ms** | **5,407 files/sec** | 79.49 MB | 33,472 |
| `BenchmarkCheck500Keys-4` | 500 env keys + 500 typed schema rules | **28.97 ms** | **17,258 keys/sec** | 1.19 MB | 7,249 |
| `BenchmarkSecrets500Keys-4` | 500 env keys secret + entropy scan | **12.67 ms** | **39,478 keys/sec** | 221 KB | 2,055 |

Reproduce on your own machine:

```bash
go test -run=^$ -bench=. -benchmem -benchtime=2s ./cmd/dotenv-vet
```

Test suite quality: **92.1% total statement coverage** across `./cmd/... ./internal/...`, **0 data races** under `go test -race ./...`, and Go native fuzzing (`FuzzParseDotenv` & `FuzzParseSchema`).

---

## Roadmap

- [ ] **v0.2.0**: Custom user-defined secret regexes & allowlists in `.dotenv-vet.toml`
- [ ] **v0.2.0**: Additional language extractors (Ruby, PHP, Java/Kotlin, Shell)
- [ ] **v0.3.0**: Multi-environment matrix validation (`.env.development`, `.env.staging`, `.env.production`)
- [ ] **v0.3.0**: Homebrew tap & Scoop manifest for one-line package manager installs

---

## Contributing, Security & License

- **Documentation**: [docs/index.md](docs/index.md) · [CLI Reference](docs/cli-reference.md) · [Schema Reference](docs/schema-reference.md) · [CI Integration](docs/ci-integration.md) · [Security & Redaction](docs/security.md)
- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **Security**: Zero-leak redaction guarantees and responsible disclosure in [SECURITY.md](SECURITY.md)
- **License**: [MIT License](LICENSE) © 2026 azidovex

---

## Star History

<a href="https://star-history.com/#azidovex/dotenv-vet&Date">
  <img src="https://api.star-history.com/svg?repos=azidovex/dotenv-vet&type=Date" alt="Star History Chart" width="600" />
</a>
