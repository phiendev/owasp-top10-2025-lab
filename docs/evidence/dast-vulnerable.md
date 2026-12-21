# ZAP baseline — vulnerable mode

Source: `runtime/reports/zap-vulnerable.json`  
ZAP 2.17.1, generated Mon, 21 Dec 2026 07:43:48.

Alerts: **9**. Missing-header alerts present: **10021 X-Content-Type-Options, 10038 Content-Security-Policy, 10063 Permissions-Policy**; not reported: none.

| Plugin | Risk | Count | Alert |
|---|---|---|---|
| 10038 | Medium (High) | 1 | Content Security Policy (CSP) Header Not Set |
| 10020 | Medium (Medium) | 1 | Missing Anti-clickjacking Header |
| 90004 | Low (Medium) | 1 | Cross-Origin-Embedder-Policy Header Missing or Invalid |
| 90004 | Low (Medium) | 1 | Cross-Origin-Opener-Policy Header Missing or Invalid |
| 90004 | Low (Medium) | 1 | Cross-Origin-Resource-Policy Header Missing or Invalid |
| 10063 | Low (Medium) | 3 | Permissions Policy Header Not Set |
| 10036 | Low (High) | 3 | Server Leaks Version Information via "Server" HTTP Response Header Field |
| 10021 | Low (Medium) | 1 | X-Content-Type-Options Header Missing |
| 10049 | Informational (Medium) | 3 | Storable and Cacheable Content |
