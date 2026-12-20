# CI & Pre-commit Integration

`dotenv-vet` is built to drop cleanly into GitHub Actions, GitLab CI, Jenkins, and local `pre-commit` hooks with zero external runtime dependencies.

---

## GitHub Actions (Reusable Action)

The repository ships a composite GitHub Action (`action.yml`) that runs `dotenv-vet`, writes a GitHub Job Summary, optionally uploads **SARIF 2.1.0** results to GitHub Code Scanning, and optionally comments a report on pull requests.

### Basic Workflow with Code Scanning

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

      - name: Run dotenv-vet check
        uses: azidovex/dotenv-vet@v0.1.0
        with:
          command: check
          env-file: .env.example
          schema-file: .env.schema
          strict: "true"
          upload-sarif: "true"
          comment-pr: "true"

      - name: Scan repository for leaked secrets
        uses: azidovex/dotenv-vet@v0.1.0
        with:
          command: secrets
          path: .
          upload-sarif: "true"
```

### Action Inputs

| Input | Default | Description |
|---|---|---|
| `command` | `check` | Subcommand to run: `check`, `scan`, `secrets`, or `diff` |
| `env-file` | `.env` | Path to the `.env` file to validate (used by `check`) |
| `schema-file` | `.env.schema` | Path to `.env.schema` (used by `check`) |
| `example-file` | `""` | Optional path to `.env.example` (used by `check`) |
| `path` | `.` | Repository directory to scan (for `scan` and `secrets`; for `check`, `--dir` is only passed when explicitly configured) |
| `strict` | `"false"` | Fail on warnings as well as errors |
| `sarif-file` | `dotenv-vet.sarif` | Output path for the SARIF 2.1.0 report |
| `upload-sarif` | `"true"` | Upload non-empty SARIF report to GitHub Code Scanning |
| `comment-pr` | `"false"` | Post or update a summary comment on pull requests |
| `version` | `latest` | `dotenv-vet` version (`v0.1.0`, `latest`, or `source`) |
| `go-version` | `"1.24"` | Go version used when building from source |
| `args` | `""` | Extra CLI flags passed directly to `dotenv-vet` |

### Action Outputs

| Output | Description |
|---|---|
| `sarif-file` | Path to the generated SARIF 2.1.0 file |
| `exit-code` | Exit code returned by `dotenv-vet` (`0`, `1`, or `2`) |

---

## Manual SARIF 2.1.0 Upload

If you prefer calling the CLI directly in your workflow:

```yaml
- name: Run dotenv-vet (SARIF)
  run: |
    dotenv-vet check --env .env.example --schema .env.schema --format sarif > dotenv-vet.sarif
  continue-on-error: true

- name: Upload SARIF to GitHub Code Scanning
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: dotenv-vet.sarif
```

---

## JUnit XML for Jenkins / GitLab CI / CircleCI

Generate JUnit XML test reports for CI test dashboards:

```bash
dotenv-vet check --env .env.example --schema .env.schema --format junit > reports/dotenv-vet-junit.xml
```

Example `.gitlab-ci.yml` job:

```yaml
dotenv-vet:
  image: golang:1.24
  script:
    - go install github.com/azidovex/dotenv-vet/cmd/dotenv-vet@latest
    - dotenv-vet check --env .env.example --schema .env.schema --format junit > dotenv-vet.xml
  artifacts:
    when: always
    reports:
      junit: dotenv-vet.xml
```

---

## Pre-commit Hooks

Add `dotenv-vet` to your `.pre-commit-config.yaml` to catch schema drift and accidental secret leaks before commits leave your machine:

```yaml
repos:
  - repo: https://github.com/azidovex/dotenv-vet
    rev: v0.1.0
    hooks:
      - id: dotenv-vet-check
        # If your repository does not track .env, validate .env.example instead:
        # args: ["--env", ".env.example"]
      - id: dotenv-vet-secrets
```

Available hook IDs defined in `.pre-commit-hooks.yaml`:

| Hook ID | Command | Purpose |
|---|---|---|
| `dotenv-vet-check` | `dotenv-vet check` | Validates `.env` against `.env.schema` and checks for syntax errors, duplicates, and leaked secrets |
| `dotenv-vet-secrets` | `dotenv-vet secrets --staged` | Scans staged git changes (`git diff --cached`) for leaked credentials and high-entropy tokens without flagging untracked local `.env` files |
