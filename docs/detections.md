# Detection rules

Detection is application-layer only (no ELK/SIEM and no network capture):

- nginx + ModSecurity CRS log traffic at the WAF,
- the Flask app writes a JSON audit log in secure mode,
- `detections/detect.py` applies rule-based checks and writes JSON alerts.

## Log sources

| File | Written by | Fields used by the rules |
|---|---|---|
| `runtime/waf/access.jsonl` | nginx (`security/waf/logging.conf.template`) | `ts`, `src`, `method`, `uri`, `status`, `cookie`, `auth_token`, `body`, `user_agent` |
| `runtime/waf/modsecurity.json` | ModSecurity (JSON audit format) | `transaction.client_ip`, `request.uri/method`, `response.http_code`, `messages[].message/details.tags/ruleId` |
| `runtime/audit/app.jsonl` | app, secure mode only (`security.audit()`) | `ts`, `event`, `src`, `path`, plus event-specific fields such as `url`, `user_id`, `allowed`, `username`, `reason`, `query` |

Vulnerable mode intentionally writes no app audit events (that is the A09
weakness); WAF logs still cover attack detection in both modes.

## Rules

| Source | Category | Rule | Trigger |
|---|---|---|---|
| waf-access | A01 | `waf-idor-unauth-user-read` | `GET /api/users/<n>` without a session cookie |
| waf-access | A01 | `waf-ssrf-internal-url` | `/fetch?url=` targets loopback/private/internal host |
| waf-access | A02 | `waf-debug-config-access` | Any request to `/debug/config` |
| waf-access | A06 | `waf-admin-password-reset` | `/reset/request` or `/reset/confirm` with `username=admin` |
| waf-access | A07 | `waf-brute-force-login` | ≥ 5 failed `POST /login` (HTTP 401) for the same source + username within 60 s |
| waf-access | A08 | `waf-admin-token-use` | `GET /admin` carrying `X-Auth-Token` |
| waf-access | A10 | `waf-divide-error-probe` | `/divide` returns 5xx or has non-integer/zero divisor |
| modsecurity | A05 | `waf-crs-sqli` | CRS message/tag for SQL injection |
| modsecurity | A05 | `waf-crs-xss` | CRS message/tag for XSS |
| app-audit | A01 | `app-idor-denied-user-read` | `user_viewed` with `allowed=false` |
| app-audit | A01 | `app-ssrf-internal-url` | `url_fetched` or `ssrf_blocked` to an internal URL |
| app-audit | A02 | `app-debug-config-access` | `debug_config_viewed` or `debug_config_blocked` |
| app-audit | A05 | `app-sqli-pattern-in-search` | `search` query matches SQLi-like regex |
| app-audit | A06 | `app-admin-password-reset` | `reset_requested` / `password_reset` for `admin` |
| app-audit | A07 | `app-brute-force-login` | ≥ 5 `login_failed` / `login_blocked` for the same source + username within 60 s |
| app-audit | A08 | `app-admin-token-activity` | `admin_access` or `admin_access_denied` |
| app-audit | A10 | `app-error-handling-probe` | `unhandled_error` or `invalid_input` on `/divide` |

## Why these rules

- **WAF access rules** need context the proxy already has: missing session
  cookie (IDOR), `X-Auth-Token` on `/admin` (A08), request body with
  `username=admin` (A06), failed login bursts (A07) and invalid `/divide`
  input (A10). This catches attacks even when ModSecurity CRS does not block
  them.
- **ModSecurity CRS rules** cover inline-blocked injection payloads (A05) and
  give the HTTP status/rule ID in the alert detail (`HTTP 403`, CRS rule
  `942100` / `941100` in the latest run).
- **App audit rules** provide application context in secure mode: denied IDOR
  reads, blocked SSRF, debug endpoint hits, SQLi-like search queries, admin
  reset attempts, admin token activity and error probes.
- **Burst rules** use a sliding 60 s window per source + username with a
  threshold of 5, matching the secure lockout threshold (5/15 min). Benign
  traffic makes at most one login per run, so it never crosses the threshold.

## Scenario → detection matrix

`make verify` runs benign and attack traffic through the WAF in each mode and
replays each phase snapshot through the rules:

| Phase | Expected alerts | Evidence |
|---|---|---|
| Benign traffic, vulnerable mode | 0 | `docs/evidence/detections-vulnerable.md` |
| Benign traffic, secure mode | 0 | `docs/evidence/detections-secure.md` |
| Attack traffic, vulnerable mode | 15 (WAF access + ModSecurity; A01/A02/A05/A06/A07/A08/A10) | `docs/evidence/detections-vulnerable.md` |
| Attack traffic, secure mode | 24 (WAF access + ModSecurity + app audit) | `docs/evidence/detections-secure.md` |

A03 (dependency), A04 (crypto) and A09 (logging) are covered by the scan and
audit-log checks rather than WAF alert rules; see
[owasp-mapping.md](owasp-mapping.md).

## Running

```sh
detections/test_detect.py            # assert-based rule self-tests (make test-detections)
python3 detections/detect.py         # run over runtime/waf/* and runtime/audit/app.jsonl
python3 detections/detect.py --expect clean    # fail if any alert (benign baseline)
python3 detections/detect.py --expect alerts   # fail if no alert (attack traffic)
```

Output: alerts printed to stdout and written to
`runtime/reports/alerts.json` (override with `--out`). Each alert has `ts`,
`category`, `rule`, `severity`, `source` and `detail`.

## False-positive baseline

Benign traffic (`make benign-waf`) exercises index, health, version, login,
own profile, search, comments, allowed `/fetch` to `app:8000`, divide with
valid numbers, token issue and reset request for the demo user. The expected
result is **0 alerts** in both modes; `make verify` asserts this per mode over
an isolated log snapshot. The same snapshot mechanism asserts > 0 alerts for
attack traffic (`make attack-waf`).

## Tuning and extension

- Thresholds are constants at the top of `detections/detect.py`
  (`BURST_WINDOW_SECONDS = 60`, `BURST_THRESHOLD = 5`, `SQLI_RE`). Change them
  there, then rerun `make test-detections && make verify`.
- New WAF logs fields go in `security/waf/logging.conf.template`; new app
  events go through `security.audit()` in the relevant route.
- New rules should be added to `detections/detect.py` and `test_detect.py`
  (positive + benign test), then documented in the rule table above.
- Lab-calibrated: a slow brute force under the threshold is not alerted, and
  the internal URL check is a hostname/IP heuristic. This is intentional for
  a local lab.

## Limitations

- WAF CRS blocks obvious SQLi/XSS inline and logs them; it is not a full WAF
  tuning exercise.
- Detection depends on the attacker coming from a non-trusted source; lab
  traffic uses fixed container IPs.
- Brute-force detection uses a simple 60 s/5-event window per source+username.
- No host/network intrusion detection, no long-term log storage, no SIEM.
- The app audit log is written only in secure mode by design (A09 contrast).

See [runbooks/triage.md](runbooks/triage.md) for what to do with an alert.
