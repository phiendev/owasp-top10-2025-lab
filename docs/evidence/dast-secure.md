# ZAP baseline — secure mode

Source: `runtime/reports/zap-secure.json`  
ZAP 2.17.1, generated Mon, 21 Dec 2026 02:41:56.

Alerts: **5**. Missing-header alerts present: **none**; not reported: 10021 X-Content-Type-Options, 10038 Content-Security-Policy, 10063 Permissions-Policy.

| Plugin | Risk | Count | Alert |
|---|---|---|---|
| 90004 | Low (Medium) | 1 | Cross-Origin-Embedder-Policy Header Missing or Invalid |
| 90004 | Low (Medium) | 1 | Cross-Origin-Opener-Policy Header Missing or Invalid |
| 90004 | Low (Medium) | 1 | Cross-Origin-Resource-Policy Header Missing or Invalid |
| 10036 | Low (High) | 2 | Server Leaks Version Information via "Server" HTTP Response Header Field |
| 10049 | Informational (Medium) | 3 | Storable and Cacheable Content |
