# Static scan results

Commands: `make scan-sast`, `make scan-sca`, `make scan-secrets`.

## Semgrep SAST — 7 finding(s)

| Category | Rule | Location |
|---|---|---|
| A01:2025 | owasp-a01-ssrf-unrestricted-fetch | app/routes/access.py:68 |
| A02:2025 | owasp-a02-debug-endpoint-exposes-secrets | app/routes/misconfig.py:17 |
| A04:2025 | owasp-a04-weak-md5-password-hash | app/security.py:31 |
| A05:2025 | owasp-a05-sql-injection-formatted-query | app/routes/injection.py:28 |
| A06:2025 | owasp-a06-predictable-reset-token | app/routes/reset.py:49 |
| A08:2025 | owasp-a08-token-signature-check-mode-gated | app/security.py:87 |
| A10:2025 | owasp-a10-traceback-in-response | app/app.py:61 |

## Trivy SCA — vulnerable requirements (4 CVE(s))

| CVE | Package | Installed | Fixed | Severity |
|---|---|---|---|---|
| CVE-2023-32681 | requests | 2.25.1 | 2.31.0 | MEDIUM |
| CVE-2024-35195 | requests | 2.25.1 | 2.32.0 | MEDIUM |
| CVE-2024-47081 | requests | 2.25.1 | 2.32.4 | MEDIUM |
| CVE-2026-25645 | requests | 2.25.1 | 2.33.0 | MEDIUM |

## Trivy SCA — secure requirements (0 CVE(s))

`app/requirements-secure.txt` is clean (requests 2.34.2).

## Gitleaks secret scan

Leaks: **0** (config `security/gitleaks/gitleaks.toml`, git history).
