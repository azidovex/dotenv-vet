# Getting Started

This guide walks you through installing `dotenv-vet`, creating your first `.env.schema`, and running every check against your project.

---

## Installation

### Using `go install` (Go 1.23+)

```bash
go install github.com/azidovex/dotenv-vet/cmd/dotenv-vet@latest
dotenv-vet version
```

### Using Homebrew (macOS and Linux)

With Homebrew already installed, add the repository as a tap and install the prebuilt binary:

```bash
brew tap azidovex/dotenv-vet https://github.com/azidovex/dotenv-vet.git
brew install azidovex/dotenv-vet/dotenv-vet
dotenv-vet version
```

### Using Scoop (64-bit Windows)

With Scoop already installed, install directly from the repository's manifest:

```powershell
scoop install https://raw.githubusercontent.com/azidovex/dotenv-vet/main/scoop/dotenv-vet.json
dotenv-vet version
```

Both package definitions pin release `v0.1.0` and verify its archive against the SHA256 value from the release's [`checksums.txt`](https://github.com/azidovex/dotenv-vet/releases/download/v0.1.0/checksums.txt). They don't require a separate package registry. For a later release, update the version, archive URLs (where explicit), and all checksums together.

### Building from Source

```bash
git clone https://github.com/azidovex/dotenv-vet.git
cd dotenv-vet
go build -trimpath -o dotenv-vet ./cmd/dotenv-vet
./dotenv-vet version
```

---

## Step 1: Bootstrap `.env.schema` with `init`

If your project already has a `.env` file (or source files referencing environment variables), scaffold `.env.schema` and `.dotenv-vet.toml` automatically:

```bash
dotenv-vet init
```

`dotenv-vet` inspects existing keys from `.env` (or scans source code if `.env` is absent), infers likely types (`port`, `url`, `email`, `bool`, `int`, `float`, `string`), marks sensitive key names (`*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `*_API_KEY`) as `secret`, and writes `.env.schema` plus `.dotenv-vet.toml`.

You can also run the dedicated generators individually:

```bash
# Generate .env.schema from an existing .env file
dotenv-vet gen-schema --env .env --out .env.schema

# Generate a sanitized .env.example from .env and .env.schema (all secrets stripped/replaced)
dotenv-vet gen-example --env .env --schema .env.schema --out .env.example
```

---

## Step 2: Refine Your `.env.schema`

Review the generated `.env.schema` and tighten constraints where needed:

```ini
# Application environment
APP_ENV=enum(development,staging,production) required
PORT=port default(8080)
DATABASE_URL=url required secret
API_KEY=string required secret
DEBUG=bool default(false)
MAX_WORKERS=int min=1 max=64 default(4)
SUPPORT_EMAIL=email required
```

See the [Schema Reference](schema-reference.md) for all supported types and modifiers.

---

## Step 3: Run `dotenv-vet check`

`check` validates your `.env` file against `.env.schema` (and optionally checks `.env.example` drift, code usage, and secrets):

```bash
dotenv-vet check --env .env --schema .env.schema
```

Add `--strict` in CI to treat warnings (such as unknown keys or unused variables) as failures:

```bash
dotenv-vet check --env .env --schema .env.schema --strict
```

---

## Step 4: Scan Source Code with `scan`

`scan` walks your repository concurrently using a bounded worker pool, extracts environment variable references across Go, JS/TS, Python, Rust, Dockerfile, and YAML, and cross-checks them against `.env` and `.env.schema`:

```bash
dotenv-vet scan --dir . --env .env --schema .env.schema
```

It catches two high-value bug classes:

1. **Undefined references**: code reads `process.env.REDIS_URLL` (typo) or `os.Getenv("STRIPE_WEBHOOK_SECRET")` that is missing from `.env` and `.env.schema`.
2. **Unused keys**: `.env` declares `LEGACY_UNUSED_FLAG=true` that is never referenced anywhere in the codebase.

Standard OS and CI variables (`PATH`, `HOME`, `USER`, `PWD`, `SHELL`, `TERM`, `CI`, `GITHUB_ACTIONS`, `NODE_ENV`) are ignored by default to avoid noise.

---

## Step 5: Compare Environments with `diff`

Compare any two `.env` files—such as `.env` vs `.env.example`, or `.env.staging` vs `.env.production`:

```bash
dotenv-vet diff .env .env.example
```

`diff` reports:

- Keys missing in file A or file B
- Empty required values
- Value differences (with secret values **automatically redacted**)

---

## Step 6: Catch Leaked Secrets with `secrets`

Scan tracked files, `.env.example`, or staged git changes for hardcoded credentials and high-entropy tokens:

```bash
# Scan a directory
dotenv-vet secrets --dir .

# Scan only git staged changes (ideal for pre-commit hooks)
dotenv-vet secrets --staged
```

!!! tip "Try the built-in examples"
    Clone the repository and run `dotenv-vet` against `examples/clean-app` (100% passing) and `examples/broken-app` (intentional schema errors, undefined/unused code references, drift, and synthetic secret patterns):

    ```bash
    dotenv-vet check --env examples/clean-app/.env --schema examples/clean-app/.env.schema --dir examples/clean-app
    dotenv-vet check --env examples/broken-app/.env --schema examples/broken-app/.env.schema --dir examples/broken-app
    dotenv-vet secrets --dir examples/broken-app
    ```
