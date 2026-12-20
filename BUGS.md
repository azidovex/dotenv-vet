# Known Issues & Audit Resolution Log (`BUGS.md`)

This document tracks all findings identified during the adversarial QA and security audit in [`LOOPHOLES.md`](LOOPHOLES.md) along with their root causes and resolutions prior to `v0.1.0`.

## Summary

- **Critical:** 0
- **High:** 3 (3 resolved)
- **Medium:** 5 (5 resolved)
- **Low:** 4 (3 resolved, 1 tracked as acceptable performance tradeoff)

---

## Resolution Table

| ID | Severity | Category | Summary | Status | Resolution |
|---|---|---|---|---|---|
| **LPH-001** | High | Correctness | JSON report emitted `"passed": true` when `--strict` failed with exit code `1` on warnings | **Resolved** | Updated `emitReport` / report rendering so `Summary.Passed` reflects `rep.ExitCode(opts.Strict) == model.ExitOK` across all formats, with regression test. |
| **LPH-002** | High | Correctness | SARIF 2.1.0 `artifactLocation.uri` paths were inconsistent / non-repo-relative on subdirectory scans | **Resolved** | Normalized `Location.File` paths relative to CWD in `cmdScan` and `cmdSecrets` so SARIF URIs consistently map to repository-relative paths, with regression test. |
| **LPH-003** | High | DX | `dotenv-vet init` scaffolded `.dotenv-vet.toml`, but no command read it | **Resolved** | Implemented a stdlib `.dotenv-vet.toml` loader applying `env`, `schema`, `strict`, and `format` defaults when present in CWD (overridable by explicit CLI flags), with regression test. |
| **LPH-004** | Medium | DX | `.pre-commit-hooks.yaml` ran `dotenv-vet secrets` on the whole working tree (blocking on untracked `.env`) and had inaccurate `dotenv-vet-check` description | **Resolved** | Updated `dotenv-vet-secrets` entry to `dotenv-vet secrets --staged` (`pass_filenames: false`) and aligned `dotenv-vet-check` description and docs. |
| **LPH-005** | Medium | Correctness | `action.yml` could upload a 0-byte SARIF file on exit code `2` and unconditionally passed `--dir .` on `check` | **Resolved** | Added `[ -s "${VET_SARIF_FILE}" ]` guard (`sarif-ready=true`) before `upload-sarif@v3` and stopped forcing `--dir .` on `command: check` unless explicitly configured. |
| **LPH-006** | Medium | Correctness | JUnit XML emitted `<failure>` for `warning` findings even when `--strict` was `false` | **Resolved** | Updated `internal/report/junit.go` to emit `<failure>` for `SeverityWarning` only when `opts.Strict` is `true` (otherwise `<system-out>`), with regression test. |
| **LPH-007** | Medium | Docs | `docs/cli-reference.md` had flag, default, subcommand, and exit-code mismatches vs `cmd/dotenv-vet/commands.go` | **Resolved** | Synced `docs/cli-reference.md` and `docs/getting-started.md` with exact flags, aliases, defaults, positional arguments, `.dotenv-vet.toml` behavior, and exit codes. |
| **LPH-008** | Medium | Docs | `docs/security.md` implied `secrets.ScanDir` honored `.gitignore` | **Resolved** | Clarified in `docs/security.md` that `.gitignore` awareness applies to `dotenv-vet scan`, while `dotenv-vet secrets` scans working-tree files (including untracked `.env`) unless `--staged` is used. |
| **LPH-009** | Low | Security | `dotenv.ParseFile` and `schema.ParseFile` used unbounded `os.ReadFile` | **Resolved** | Enforced `MaxFileSize = 10 * 1024 * 1024` (10 MB) via `os.Stat` and `io.LimitReader` in `internal/dotenv/parser.go` and `internal/schema/parser.go`, with oversized-file regression tests. |
| **LPH-010** | Low | Docs | `DESIGN.md` referenced stale package names (`internal/envparse`, `internal/scanner`), omitted `internal/gen`, and listed unimplemented YAML `environment:` key-list extraction | **Resolved** | Updated `DESIGN.md` with actual package names (`internal/dotenv`, `internal/codescan`, `internal/gen`), all 8 CLI subcommands, actual YAML patterns (`${KEY}`, `${KEY:-default}`, `$KEY`), and accurate exit code semantics. |
| **LPH-011** | Low | Performance | `action.yml` runs `dotenv-vet` twice per CI invocation (once for SARIF, once for table summary) | **Tracked** | Accepted for `v0.1.0` given sub-200 ms scan latency on 1,000-file repos; candidate for single-pass multi-sink rendering in `v0.2.0`. |
| **LPH-012** | Low | Testing | `cmd/dotenv-vet` statement coverage was 71.5% | **Resolved** | Expanded E2E and CLI regression tests in `cmd/dotenv-vet/e2e_bench_test.go` and `cmd/dotenv-vet/main_test.go`, raising `cmd/dotenv-vet` coverage to **85.9%** and total repo coverage to **92.1%**. |
