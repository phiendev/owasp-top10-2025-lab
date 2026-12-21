# Detection results — vulnerable mode

Benign traffic and attack traffic are replayed through the WAF and the
detection rules run over a log snapshot for each phase.

## Benign baseline (expected: 0 alerts)

Alerts: **0**; events: WAF access 11, ModSecurity 0, app audit 0.

No alerts (expected false-positive baseline).

## Attack traffic (expected: alerts)

Alerts: **15**; events: WAF access 34, ModSecurity 16, app audit 0.

| Category | Rule | Severity | Source | Detail |
|---|---|---|---|---|
| A01 | waf-idor-unauth-user-read | high | waf-access | 172.32.0.20 requested /api/users/1 without a session cookie (status 200) |
| A01 | waf-ssrf-internal-url | high | waf-access | 172.32.0.20 asked /fetch to reach internal target http://internal:8080/secret.txt (status 200) |
| A02 | waf-debug-config-access | medium | waf-access | 172.32.0.20 accessed /debug/config (status 200) |
| A02 | waf-debug-config-access | medium | waf-access | 172.32.0.20 accessed /debug/config (status 200) |
| A05 | waf-crs-sqli | high | modsecurity | CRS blocked SQL injection from 172.32.0.20: GET /search?q=%27%20OR%201%3D1-- -> HTTP 403 (rule 942100: SQL Injection Attack Detected via libinjection) |
| A05 | waf-crs-sqli | high | modsecurity | CRS blocked SQL injection from 172.32.0.20: GET /search?q=%27%20OR%201%3D1-- -> HTTP 403 (rule 942100: SQL Injection Attack Detected via libinjection) |
| A05 | waf-crs-xss | high | modsecurity | CRS blocked XSS from 172.32.0.20: POST /comments -> HTTP 403 (rule 941100: XSS Attack Detected via libinjection) |
| A06 | waf-admin-password-reset | high | waf-access | 172.32.0.20 called /reset/request for admin (status 200) |
| A06 | waf-admin-password-reset | high | waf-access | 172.32.0.20 called /reset/confirm for admin (status 200) |
| A06 | waf-admin-password-reset | high | waf-access | 172.32.0.20 called /reset/confirm for admin (status 200) |
| A07 | waf-brute-force-login | high | waf-access | 172.32.0.20 failed 5 logins for user 'a07-probe-1797820801' within 60s |
| A08 | waf-admin-token-use | high | waf-access | 172.32.0.20 called /admin with X-Auth-Token eyJ1c2VyIj... (status 200) |
| A08 | waf-admin-token-use | high | waf-access | 172.32.0.20 called /admin with X-Auth-Token eyJ1c2VyIj... (status 200) |
| A10 | waf-divide-error-probe | medium | waf-access | 172.32.0.20 probed /divide?a=1&amp;b=0 -> status 500 |
| A10 | waf-divide-error-probe | medium | waf-access | 172.32.0.20 probed /divide?a=abc&amp;b=1 -> status 500 |
