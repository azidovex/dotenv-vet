# Security & Redaction

A linting tool that inspects `.env` files handles some of the most sensitive data in your repository. `dotenv-vet` is designed from the ground up with strict redaction invariants, linear-time pattern matching, and filesystem safety guards.

---

## Secret Detection Layers

`dotenv-vet secrets` (and `dotenv-vet check`) combines two complementary detection layers:

### 1. High-Precision Provider Patterns (RE2)

All regular expressions are compiled with Go's standard `regexp` engine (RE2), which guarantees **linear-time $O(n)$ execution** and is structurally immune to Regular Expression Denial of Service (ReDoS).

Detected credential classes include:

- **AWS Access Key IDs** (`AKIA[0-9A-Z]{16}`)
- **GitHub Tokens** (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`)
- **Stripe Keys** (`sk_live_`, `rk_live_`, `sk_test_`)
- **OpenAI / Anthropic API Keys** (`sk-proj-`, `sk-ant-`, `sk-...`)
- **Slack Tokens & Webhooks** (`xox[baprs]-`)
- **Google Cloud / Firebase API Keys** (`AIza...`)
- **PEM Private Keys** (`-----BEGIN ... PRIVATE KEY-----`)
- **Database URLs with Embedded Passwords** (`postgres://user:pass@host`, `mysql://`, `mongodb://`, `redis://`)
- **JSON Web Tokens (JWTs)** (`eyJ...`)
- **Sensitive-Named Keys** (`*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `*_API_KEY`, `PRIVATE_KEY`) carrying non-placeholder values

### 2. Shannon Entropy Analysis

To catch custom or unknown token formats, `dotenv-vet` computes per-character Shannon entropy:

$$
H(X) = -\sum_{i} p(x_i) \log_2 p(x_i)
$$

To keep false positives near zero, entropy checks automatically exclude:

- Short strings (`< 16` characters)
- Standard URLs without embedded credentials, file paths, and UUIDs
- Common placeholders (`changeme`, `your-api-key-here`, `your_api_key_here`, `example`, `placeholder`, `xxx`, `<...>`)

### Inline Suppression

If a line contains a known benign synthetic value (such as a test fixture), you can suppress it explicitly with an inline comment:

```ini
TEST_FIXTURE_TOKEN=synthetic-value # dotenv-vet:ignore-secret
```

---

## Strict Redaction Invariants

!!! danger "Zero-Leak Output Guarantee"
    Raw secret values **must never** appear in stdout, stderr, terminal tables, JSON, SARIF 2.1.0, JUnit XML, error messages, or logs.

`dotenv-vet` enforces this invariant structurally across every package:

1. **JSON Serialization Barrier**: `model.EnvEntry.Value` and `model.EnvEntry.RawValue` are tagged `json:"-"` so accidental `json.Marshal` calls can never emit raw values.
2. **Centralized `model.RedactValue(s)`**: Every user-facing snippet passes through a single Unicode-safe redactor:
   - Empty string (`""`) $\rightarrow$ `""`
   - Length `1..8` runes $\rightarrow$ `"***"` (**0 characters exposed**)
   - Length `>= 9` runes $\rightarrow$ exposes at most `min(5, len/4)` runes split across prefix and suffix around `"***"` (never more than 5 runes and never more than 25% of the secret)
   - Control characters (`\r`, `\n`, `\t`, etc.) in exposed slices are replaced with `?` to prevent terminal escape injection
3. **Automated Leak Tests**: Unit and integration tests assert that known fixture secrets never appear as substrings anywhere in terminal, JSON, SARIF, or JUnit output.

---

## Filesystem & DoS Guards

When walking repositories with `dotenv-vet scan` or `dotenv-vet secrets`:

- **Symlink Escape Prevention**: Symlink directory entries are skipped so symlinks cannot cause infinite loops or read files outside the repository root.
- **Binary File Filtering**: Files containing a NUL byte (`0x00`) in their header are skipped immediately.
- **5 MB File Size Cap**: Files larger than 5 MB are skipped gracefully to prevent memory exhaustion on vendored bundles or database dumps.
- **`.gitignore` Awareness**: `dotenv-vet scan` honors root and nested `.gitignore` patterns (plus default ignored directories `.git/`, `node_modules/`, `vendor/`, `dist/`, `build/`, `target/`, `.venv/`, `__pycache__/`, `.next/`, `.cache/`). By contrast, `dotenv-vet secrets` intentionally scans working-tree files—including untracked or gitignored `.env` files—while skipping default ignored directories; pass `--staged` to restrict secret scanning to staged git changes (`git diff --cached`).
- **Bounded Concurrency**: Worker pools are capped at `min(NumCPU, 8)` to avoid file descriptor exhaustion (`EMFILE`) on large monorepos.
- **Offline, Zero-Dependency Execution**: No telemetry, no network calls, and no third-party Go modules.

---

## Reporting a Security Issue

Please see [SECURITY.md](https://github.com/azidovex/dotenv-vet/blob/main/SECURITY.md) for responsible disclosure instructions.
