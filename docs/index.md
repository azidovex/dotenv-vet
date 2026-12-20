# dotenv-vet

> **`go vet` for your `.env` files.** Validate typed schemas, scan source code for missing or unused environment variables, detect drift across environments, and catch secret leaks in milliseconds.

`dotenv-vet` is a **zero-dependency Go CLI & CI static analysis tool** built exclusively on the Go standard library. It ships as a single static binary (`CGO_ENABLED=0`) and runs completely offline in local terminals, pre-commit hooks, and CI/CD pipelines.

---

## Why dotenv-vet?

Broken environment configuration is one of the most common causes of production outages and painful onboarding:

- **Runtime crashes from bad values**: `PORT=not-a-port` or `MAX_WORKERS=999` only blows up after deploy.
- **Silent drift**: A new variable is added in code (`os.Getenv("STRIPE_WEBHOOK_SECRET")`), committed to main, and never added to `.env.example` or staging.
- **Dead configuration**: Legacy flags pile up in `.env` long after their code was deleted.
- **Accidental secret leaks**: Real credentials or high-entropy tokens slip into `.env.example` or git commits.

`dotenv-vet` catches all four in a single fast pass.

---

## Core Capabilities

| Capability | Command | What It Catches |
|---|---|---|
| **Typed Schema Validation** | `dotenv-vet check` | Missing required keys, invalid `int`/`float`/`bool`/`port`/`url`/`email`/`enum`/`regex` values, out-of-range numbers, duplicate keys, parse errors |
| **Multi-Language Code Scan** | `dotenv-vet scan` | Undefined env vars referenced in Go, JS/TS, Python, Rust, Dockerfile, or YAML; unused keys declared in `.env` |
| **Environment Drift Diff** | `dotenv-vet diff` | Missing keys, extra keys, empty required values, and value differences between `.env`, `.env.example`, staging, and production |
| **Secret Leak Detection** | `dotenv-vet secrets` | Provider API keys (AWS, GitHub, Stripe, OpenAI, Slack, GCP), PEM private keys, DB URLs with passwords, JWTs, and high-entropy tokens |
| **Zero-Friction Bootstrapping** | `dotenv-vet init` / `gen-schema` / `gen-example` | Infer a typed `.env.schema` or sanitized `.env.example` directly from existing `.env` files and source code |
| **CI-Native Reporting** | `--format table\|json\|sarif\|junit` | ANSI terminal reports, machine-readable JSON, SARIF 2.1.0 for GitHub Code Scanning, and JUnit XML |

---

## Quick Install

=== "Go Install"

    ```bash
    go install github.com/azidovex/dotenv-vet/cmd/dotenv-vet@latest
    ```

=== "From Source"

    ```bash
    git clone https://github.com/azidovex/dotenv-vet.git
    cd dotenv-vet
    go build -trimpath -o bin/dotenv-vet ./cmd/dotenv-vet
    ```

=== "GitHub Releases"

    Download prebuilt `CGO_ENABLED=0` static binaries for Linux (`amd64`/`arm64`), macOS (`amd64`/`arm64`), and Windows (`amd64`) from the [GitHub Releases](https://github.com/azidovex/dotenv-vet/releases) page.

---

## 30-Second Quickstart

```bash
# 1. Bootstrap a typed .env.schema from your existing .env file
dotenv-vet init

# 2. Validate .env against .env.schema, scan source code, and check for secret leaks
dotenv-vet check

# 3. Compare .env against .env.example (values redacted automatically)
dotenv-vet diff .env .env.example

# 4. Scan repository files or staged git changes for leaked secrets
dotenv-vet secrets --staged
```

---

## Architecture at a Glance

```mermaid
flowchart LR
    CLI["cmd/dotenv-vet<br/>CLI & Subcommands"]
    ENV["dotenv<br/>.env Parser"]
    SCH["schema<br/>Schema Parser & Validator"]
    SCN["codescan<br/>Concurrent Code Scanner"]
    SEC["secrets<br/>Pattern + Entropy Engine"]
    DRF["diff<br/>Env Drift Engine"]
    REP["report<br/>Table / JSON / SARIF / JUnit"]

    CLI --> ENV & SCH & SCN & SEC & DRF
    ENV & SCH & SCN & SEC & DRF --> REP
```

---

## Next Steps

- [Getting Started](getting-started.md) — walkthrough of every subcommand with real examples
- [Schema Reference](schema-reference.md) — full `.env.schema` grammar, types, and modifiers
- [CLI Reference](cli-reference.md) — flags, output formats, and exit codes
- [CI & Pre-commit](ci-integration.md) — GitHub Actions, SARIF 2.1.0 Code Scanning, and pre-commit hooks
- [Security & Redaction](security.md) — secret detection layers, Shannon entropy, and redaction invariants
