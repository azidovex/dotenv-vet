# Contributing to dotenv-vet

Thank you for your interest in contributing to **dotenv-vet**! We welcome bug reports, feature requests, documentation improvements, and pull requests.

## Development Setup

### Prerequisites

- Go 1.22+
- Git

### Clone & Verify

```bash
git clone https://github.com/azidovex/dotenv-vet.git
cd dotenv-vet
go test ./...
```

### Build Locally

```bash
go build -o bin/dotenv-vet ./cmd/dotenv-vet
./bin/dotenv-vet --help
```

## Making Changes

1. Fork the repository and create a topic branch from `main`:
   ```bash
   git checkout -b feat/my-improvement
   ```
2. Keep changes focused and well-tested. Add unit tests for new behavior or bug fixes.
3. Follow standard Go formatting and conventions:
   ```bash
   gofmt -s -w .
   go vet ./...
   go test -race ./...
   ```
4. If you change CLI flags, schema syntax, or output formats, update the relevant documentation and examples under `docs/` and `examples/`.

## Commit Messages

We follow [Conventional Commits](https://www.conventionalcommits.org/):

- `feat:` — new feature
- `fix:` — bug fix
- `docs:` — documentation-only changes
- `test:` — adding or updating tests
- `refactor:` — code restructuring without behavior changes
- `chore:` — maintenance, CI, or dependency updates

## Pull Requests

- Fill out the pull request template completely.
- Link any related issues (`Closes #123`).
- Ensure CI checks (linting, tests, builds) pass before requesting review.

## Code of Conduct

All contributors are expected to uphold our [Code of Conduct](CODE_OF_CONDUCT.md).
