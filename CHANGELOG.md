# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `.dotenv-vet.toml` supports `custom_patterns` (extra RE2 secret patterns, reported as `secret/custom-pattern` with redacted values), `allowlist_keys` and `allowlist_paths`; invalid patterns exit with code 2 (#3).

## [0.1.0] - 2026-12-20

### Added

- Core `.env` parser with line/column spans, multiline support, quoting, interpolation tracking, and duplicate key detection.
- Typed `.env.schema` validator supporting `string`, `int`, `float`, `bool`, `port`, `url`, `email`, `enum(...)`, `required`, `default(...)`, `secret`, and numeric bounds (`min=`, `max=`).
- Multi-language source code scanner (`scan`) detecting environment variable references across Go, TypeScript/JavaScript, Python, Rust, Ruby, Shell, and more to catch undefined references and unused keys.
- Drift comparison (`diff`) between `.env`, `.env.example`, and `.env.schema` with automatic secret value redaction.
- Secret leak detector (`secrets`) using pattern matching and Shannon entropy analysis.
- Schema generator (`init`) to bootstrap `.env.schema` and `.env.example` from existing `.env` files and source code.
- Multiple output formats: styled terminal output, JSON, and SARIF 2.1.0 for GitHub Code Scanning.
- Example applications (`examples/clean-app` and `examples/broken-app`) demonstrating passing and failing validations.

[Unreleased]: https://github.com/azidovex/dotenv-vet/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/azidovex/dotenv-vet/releases/tag/v0.1.0
