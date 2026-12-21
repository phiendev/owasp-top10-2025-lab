# OWASP Top 10:2025 mapping

Each category has a vulnerable implementation, a real exploit check, a
detection path and a secure-mode fix verified by `make verify`. Raw evidence
for the latest run is in [evidence/before-after.md](evidence/before-after.md)
and the [evidence index](evidence/README.md).

| Category | Feature / endpoint | Vulnerable behaviour | Exploit check | Detection | Secure fix |
|---|---|---|---|---|---|
| **A01 Broken Access Control** | `GET /api/users/<id>`, `GET /fetch?url=` | Any caller reads any user record (IDOR); server fetches arbitrary URLs including `http://internal:8080` (SSRF) | `idor`, `ssrf` | WAF access: `waf-idor-unauth-user-read`, `waf-ssrf-internal-url`; app audit: `app-idor-denied-user-read`, `app-ssrf-internal-url` | Session required, owner-or-admin check; `/fetch` host:port allowlist (`app:8000`), redirects disabled → 401/403 |
| **A02 Security Misconfiguration** | `GET /debug/config`, response headers | Debug endpoint returns secret key and demo passwords; no baseline security headers | `debug_endpoint`, `security_headers` | WAF access: `waf-debug-config-access`; app audit: `app-debug-config-access`; ZAP baseline: missing X-Content-Type-Options (10021), Content-Security-Policy (10038), Permissions-Policy (10063); exploit check also flags X-Frame-Options and Referrer-Policy | `/debug/config` → 404; headers: `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, complete CSP |
| **A03 Software Supply Chain Failures** | `app/requirements.txt`, `/version` | App pins outdated `requests==2.25.1` (4 known CVEs) | `outdated_dependency` | Trivy SCA flags 4 MEDIUM CVEs in `app/requirements.txt` (CVE-2023-32681, CVE-2024-35195, CVE-2024-47081, CVE-2026-25645) | `app/requirements-secure.txt` pins `requests==2.34.2`; Trivy reports 0 vulnerabilities; `/version` shows 2.34.2 |
| **A04 Cryptographic Failures** | `POST /register`, `POST /login` | Unsalted MD5 password hashes returned in the response; session cookie lacks HttpOnly/Secure/SameSite | `weak_password_hash`, `insecure_cookie` | Semgrep SAST: `owasp-a04-weak-md5-password-hash` (`app/security.py:31`); secure audit/logs show no raw hash leak | PBKDF2-HMAC-SHA256 (600k iterations), hashes never returned; cookie flags HttpOnly, Secure, SameSite=Lax |
| **A05 Injection** | `GET /search?q=`, `POST/GET /comments` | SQL query built with f-string; comment HTML rendered unescaped (stored XSS) | `sql_injection`, `stored_xss` | ModSecurity CRS: `waf-crs-sqli`, `waf-crs-xss` (HTTP 403); app audit: `app-sqli-pattern-in-search` | Bound SQL parameters; HTML escaping of author and comment |
| **A06 Insecure Design** | `POST /reset/request`, `POST /reset/confirm` | Reset token is `md5(username)[:8]`, returned over HTTP and valid for 1 hour; account takeover possible | `predictable_reset_token`, `account_takeover` | WAF access: `waf-admin-password-reset`; app audit: `app-admin-password-reset` | Random `secrets.token_urlsafe(32)`, only SHA-256 hash stored, 15 min TTL, single use, generic response for known/unknown users |
| **A07 Authentication Failures** | `POST /login`, `/register` | Unlimited failed logins; no lockout | `no_lockout` | WAF access: `waf-brute-force-login`; app audit: `app-brute-force-login` (5 failures per user in 60 s) | Per-username lockout: 5 failures in 15 min → HTTP 429 |
| **A08 Software or Data Integrity Failures** | `POST /token`, `GET /admin` | Token signature is not verified; forged and tampered tokens accepted | `unsigned_token_accepted`, `tampered_token_accepted` | WAF access: `waf-admin-token-use`; app audit: `app-admin-token-activity`; Semgrep rule `owasp-a08-token-signature-check-mode-gated` | Full HMAC-SHA256 signature check with `hmac.compare_digest` → 401 on unsigned/tampered tokens |
| **A09 Security Logging & Alerting Failures** | `app/security.py` audit log, `detections/detect.py` | Vulnerable mode writes no app audit events; attacks rely only on WAF logs | `missing_audit_log` (reads the audit log) | Secure mode writes JSON audit events; detection rules raise alerts across WAF, ModSecurity and app audit; benign traffic yields 0 alerts | JSON audit log on security events with source IP and timestamp; rule-based alerting with benign false-positive check |
| **A10 Mishandling of Exceptional Conditions** | `GET /divide?a=&b=`, error handler | Division by zero / non-integer input leaks Python traceback; errors fail open | `traceback_leak` | WAF access: `waf-divide-error-probe`; app audit: `app-error-handling-probe`; Semgrep rule `owasp-a10-traceback-in-response` | Input validation → HTTP 400; unhandled errors return generic JSON 500 and are audited |

## Where each fix lives

| Category | Vulnerable / shared code | Secure control location |
|---|---|---|
| A01 | `app/routes/access.py` (`api_user`, `fetch_url`) | `app/routes/access.py` session + owner/admin check and `_allowed_target()` allowlist; `app/config.py` `FETCH_ALLOWLIST` |
| A02 | `app/routes/misconfig.py`, `app/app.py` | `app/routes/misconfig.py` secure 404; `app/app.py` `security_headers()` after-request hook |
| A03 | `app/requirements.txt`, `app/Dockerfile` | `app/requirements-secure.txt` selected via Docker build `ARG APP_MODE` |
| A04 | `app/security.py` `md5()`, `hash_password()` | `app/security.py` PBKDF2 branch; `app/app.py` `SESSION_COOKIE_*` settings |
| A05 | `app/routes/injection.py` | `app/routes/injection.py` parameterized `?` query and `html.escape()` |
| A06 | `app/routes/reset.py` | `app/routes/reset.py` `secrets.token_urlsafe(32)`, SHA-256 storage, 15 min TTL, delete after use |
| A07 | `app/routes/auth.py` | `app/routes/auth.py` `LOCKOUT_THRESHOLD = 5`, `LOCKOUT_WINDOW_SECONDS = 900`, `login_attempts` table |
| A08 | `app/security.py` `verify_token()` | `app/security.py` HMAC-SHA256 `sign()` + `hmac.compare_digest()` check |
| A09 | `app/security.py` `audit()` no-op in vulnerable mode | `app/security.py` JSON audit writer + `detections/detect.py` rules |
| A10 | `app/routes/errors.py`, `app/app.py` | `app/routes/errors.py` validation → 400; `app/app.py` generic JSON 500 + `audit("unhandled_error")` |

## Before/after verification

`make verify` produces the full gate table and matrix in
[evidence/verification-summary.md](evidence/verification-summary.md) and the
side-by-side observed output in
[evidence/before-after.md](evidence/before-after.md):

- Vulnerable mode: **10/10 categories exploited**, benign traffic **0 alerts**.
- Secure mode: **0/10 categories still exploited**, benign traffic **0 alerts**.
- Detection: attack traffic raises alerts in both modes (WAF/ModSecurity always;
  app audit in secure mode); benign baseline stays clean.
- DevSecOps: Semgrep 7 findings (one per covered rule A01/A02/A04/A05/A06/A08/A10),
  Trivy 4 CVEs in vulnerable requirements / 0 in secure, Gitleaks 0 leaks,
  ZAP missing-header alerts present in vulnerable and absent in secure.

Detailed per-category pages:

- Exploits: [vulnerable](evidence/exploits-vulnerable.md) ·
  [secure](evidence/exploits-secure.md)
- Detections: [vulnerable](evidence/detections-vulnerable.md) ·
  [secure](evidence/detections-secure.md)
- Scans: [scans.md](evidence/scans.md)
- ZAP: [vulnerable](evidence/dast-vulnerable.md) ·
  [secure](evidence/dast-secure.md)
