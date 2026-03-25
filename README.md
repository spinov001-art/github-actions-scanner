# GitHub Actions Security Scanner

Scan your GitHub Actions workflows for common security vulnerabilities.

**Catches script injection, unpinned actions, over-broad permissions, and more.**

## Features

- Detects 10+ security anti-patterns in workflow files
- Script injection detection (user-controlled input in `run` commands)
- Unpinned action detection (tags instead of SHA pinning)
- Permission audit (overly broad permissions)
- Secret exposure risk detection
- Fork PR security analysis
- CI/CD ready — exit code 1 on findings

## Quick Start

```bash
git clone https://github.com/spinov001-art/github-actions-scanner.git
cd github-actions-scanner

pip install pyyaml

# Scan your project
python scanner.py /path/to/your/repo

# Scan and fail on critical issues
python scanner.py /path/to/your/repo --fail-on critical

# JSON output
python scanner.py /path/to/your/repo --json
```

## What It Detects

| Issue | Severity | Description |
|-------|----------|-------------|
| Script injection | Critical | User-controlled input in `run` commands |
| Secret in logs | Critical | Secrets echoed to stdout |
| Unpinned actions | Medium | Actions using tags instead of SHA |
| Broad permissions | Medium | `write-all` or missing permissions key |
| Fork PR secrets | High | Secrets exposed to `pull_request_target` |
| Artifact poisoning | High | Untrusted artifacts executed |
| Deprecated actions | Low | Using outdated action versions |

## Example Output

```
GitHub Actions Security Scanner
================================
Scanning: /path/to/repo/.github/workflows/

ci.yml:
  [CRITICAL] Script injection risk at line 23
    User input in run command: github.event.pull_request.title
  [MEDIUM] Unpinned action at line 8
    some-org/action@v2 — pin to SHA for safety

deploy.yml:
  [MEDIUM] Overly broad permissions
    Using 'write-all' — restrict to needed permissions only

Summary: 1 critical, 0 high, 2 medium, 0 low
```

## Related Security Tools

- [GitHub Security Scanner](https://github.com/spinov001-art/github-security-scanner) — Dependency vulnerability scanning
- [Git Secrets Audit](https://github.com/spinov001-art/git-secrets-audit) — Find leaked credentials in git history
- [Env Secrets Checker](https://github.com/spinov001-art/env-secrets-checker) — Detect committed .env files
- [npm Audit Dashboard](https://github.com/spinov001-art/npm-audit-dashboard) — Cross-project npm vulnerability scanner
- [API Vulnerability Scanner](https://github.com/spinov001-art/api-vulnerability-scanner) — OWASP Top 10 API testing

## Author

**Aleksej Spinov** — Security tools for developers
- [spinov001-art.github.io](https://spinov001-art.github.io)
- [Dev.to](https://dev.to/0012303)

## License

MIT
