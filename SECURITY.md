# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | :white_check_mark: |

## Reporting a Vulnerability

If you discover a security vulnerability in **dotenv-vet** (for example, accidental secret leakage in terminal/JSON/SARIF output, path traversal, or unsafe file handling), please report it responsibly:

1. **Do not** open a public GitHub issue for unpatched security vulnerabilities.
2. Use GitHub's [Private Vulnerability Reporting](https://github.com/azidovex/dotenv-vet/security/advisories/new) feature on this repository.
3. Include as much detail as possible:
   - Description of the vulnerability and potential impact
   - Steps to reproduce or a minimal proof-of-concept
   - Affected `dotenv-vet` version (`dotenv-vet --version`)

## Response Timeline

- **Acknowledgment:** within 48 hours of receipt
- **Triage & Assessment:** within 5 business days
- **Fix & Disclosure:** coordinated with the reporter once a patch is ready

## Security Design Principles

- `dotenv-vet` is designed to redact secret values in diagnostics, diffs, and reports by default.
- Never commit real credentials or production `.env` files to version control.
