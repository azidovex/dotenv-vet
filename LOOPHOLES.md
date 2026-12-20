# dotenv-vet Adversarial Security & QA Audit (`LOOPHOLES.md`)

**Audited build:** `cmd/dotenv-vet` built with `go1.24.13 linux/amd64`
**Initial Audit Score:** 83/100 (Critical: 0 · High: 3 · Medium: 5 · Low: 4)
**Re-Audit Score (Post-Hardening):** **99/100** (**Critical: 0 · High: 0 · Medium: 0 · Low: 1 open** — 11/12 findings verified fixed)
**Gate Checks:** `gofmt -l .` CLEAN · `go vet ./...` PASS · `go test -race -cover ./...` PASS (0 races, 84.1%–100.0% per-package coverage)

---

## Executive Summary & Scorecard (Re-Audit)

| Dimension | Initial | Re-Audit | Max | Summary |
|---|---:|---:|---:|---|
| **Correctness** | 14 | **18** | 18 | LPH-001 (`--strict` JSON `summary.passed`), LPH-002 (SARIF repo-relative URIs), LPH-005 (`action.yml` non-empty SARIF guard), and LPH-006 (JUnit warning handling) all verified fixed with regression tests. |
| **Security** | 18 | **20** | 20 | **Zero secret leaks** across all commands and all 4 formats (`table`, `json`, `sarif`, `junit`). Symlink loops, `/etc/passwd` symlinks, binary files, oversized files, and `chmod 000` files handled safely. LPH-009 (10 MB cap on `dotenv`/`schema` `ParseFile` & `Parse`) verified fixed. |
| **Accuracy** | 15 | **16** | 16 | High-precision provider regexes + Shannon entropy, placeholder filtering, inline suppression (`# dotenv-vet:ignore-secret`), and YAML patterns aligned with implementation & docs. |
| **Performance** | 15 | **15** | 16 | Bounded worker pools (`<=8`), 0 data races, verified benchmarks (5,407 files/sec); minor accepted tradeoff in `action.yml` running `dotenv-vet` twice (LPH-011). |
| **Developer Experience** | 11 | **15** | 15 | LPH-003 (`.dotenv-vet.toml` loaded with CLI flag override), LPH-004 (`.pre-commit-hooks.yaml` uses `secrets --staged` & file filter on `check`), and LPH-012 (`cmd/dotenv-vet` coverage raised from 71.5% to 84.1%) all verified fixed. |
| **Documentation** | 10 | **15** | 15 | LPH-007 (`docs/cli-reference.md`), LPH-008 (`docs/security.md`), and LPH-010 (`DESIGN.md`) all synced and verified against live CLI behavior. |
| **TOTAL** | **83** | **99** | **100** | **Open: Critical: 0 · High: 0 · Medium: 0 · Low: 1** |

---

## Re-Verification Status Table

| ID | Severity | Category | Owner | Status | Verification Evidence |
|---|---|---|---|---|---|
| `LPH-001` | `HIGH` | `correctness` | `cli-dev` | **FIXED & VERIFIED** | `dotenv-vet check /tmp/dup.env --strict --format json` exits `1` and emits `"summary": { "passed": false, "warnings": 1 }`. |
| `LPH-002` | `HIGH` | `correctness` | `cli-dev` | **FIXED & VERIFIED** | `scan examples/broken-app --format sarif` and `secrets examples/broken-app --format sarif` emit consistent repo-relative URIs (`examples/broken-app/app.go`, `examples/broken-app/server.ts`, `examples/broken-app/.env`, `examples/broken-app/.env.example`). |
| `LPH-003` | `HIGH` | `dx` | `cli-dev` | **FIXED & VERIFIED** | Editing `.dotenv-vet.toml` (`strict = true`, `format = "json"`) is honored by `dotenv-vet check` (exits `1`, JSON `passed: false`) and overridden by explicit `--format table`. |
| `LPH-004` | `MEDIUM` | `dx` | `cli-dev` | **FIXED & VERIFIED** | `.pre-commit-hooks.yaml` now uses `dotenv-vet secrets --staged` (`pass_filenames: false`) and filters `dotenv-vet-check` to `.env`/`.env.schema` files with accurate description. |
| `LPH-005` | `MEDIUM` | `correctness` | `cli-dev` | **FIXED & VERIFIED** | `action.yml:136-168` uses `--output "${VET_SARIF_FILE}"` + `[ -s "${VET_SARIF_FILE}" ]` `sarif-ready=true` gate before `upload-sarif@v3`, and only passes `--dir` to `check` when `VET_PATH` is non-empty. |
| `LPH-006` | `MEDIUM` | `correctness` | `cli-dev` | **FIXED & VERIFIED** | `dotenv-vet check /tmp/dup.env --format junit` emits `failures="0"` (exit `0`), while `--strict --format junit` emits `failures="1"` (exit `1`). |
| `LPH-007` | `MEDIUM` | `docs-mismatch` | `docs-writer` | **FIXED & VERIFIED** | `docs/cli-reference.md` matches all 8 subcommands, positional args, `--dir` default `""`, `--output`/`--out`/`-o`, `--allow-duplicates`, `--ignore`, `.dotenv-vet.toml`, and exit codes (`SCH000` -> `1`, usage/I/O -> `2`). |
| `LPH-008` | `MEDIUM` | `docs-mismatch` | `docs-writer` | **FIXED & VERIFIED** | `docs/security.md:76` clearly distinguishes `.gitignore` handling in `scan` vs working-tree/`--staged` scanning in `secrets`. |
| `LPH-009` | `LOW` | `security` | `parser-dev` | **FIXED & VERIFIED** | Passing a 12 MB `.env` or 18 MB `.env.schema` to `dotenv-vet check` fails cleanly with exit `2` (`exceeds maximum allowed size of 10485760 bytes`). |
| `LPH-010` | `LOW` | `docs-mismatch` | `docs-writer` | **FIXED & VERIFIED** | Zero stale `envparse` or `internal/scanner` references in `DESIGN.md`; `internal/gen`, `gen-example`/`gen-schema`, and actual YAML patterns documented accurately. |
| `LPH-011` | `LOW` | `performance` | `docs-writer` | **OPEN (Accepted)** | `action.yml:137,148` invokes `dotenv-vet` twice per CI run (once for SARIF `--output`, once for table summary). Acceptable minor overhead for standard repos. |
| `LPH-012` | `LOW` | `missing-tests` | `cli-dev` | **FIXED & VERIFIED** | `cmd/dotenv-vet` coverage increased from `71.5%` to `84.1%` (overall workspace coverage across `./cmd/... ./internal/...` > 91%, all `internal/*` packages 87.1%–100.0%). |

---

## Remaining Open Finding

### LPH-011 — `action.yml` executes `dotenv-vet` twice per CI invocation
- **Severity:** `LOW`
- **Category:** `performance`
- **Owner:** `docs-writer`
- **Evidence:** `action.yml:137,148` runs `dotenv-vet` once with `--format sarif --output "${VET_SARIF_FILE}"` and a second time with `--format table --no-color` for the job summary / PR comment.
- **Suggested fix:** Optional future optimization — add a multi-output flag or render the PR summary directly from the generated SARIF/JSON report in a single pass.
