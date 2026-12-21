# Alert triage runbook

This runbook covers alerts produced by this local lab. All commands run from
the repository root and only touch local lab containers.

## 1. Confirm the alert

```sh
python3 detections/detect.py --out runtime/reports/alerts.json
```

Or inspect the latest verification alert pages:
[docs/evidence/detections-vulnerable.md](../evidence/detections-vulnerable.md)
and [docs/evidence/detections-secure.md](../evidence/detections-secure.md).

Record: timestamp, category, rule, severity, source (`waf-access`,
`modsecurity`, `app-audit`) and detail.

## 2. Map the rule to the OWASP category

Use the rules table in [../detections.md](../detections.md) and the mapping in
[../owasp-mapping.md](../owasp-mapping.md). For example:

- `waf-crs-sqli` / `app-sqli-pattern-in-search` → A05 Injection
- `waf-idor-unauth-user-read` / `app-idor-denied-user-read` → A01
- `app-brute-force-login` → A07 Authentication Failures

## 3. Decide whether the request was blocked

Check the WAF access log status or the app audit event:

```sh
grep '172.32.0.20' runtime/waf/access.jsonl | tail -20
grep 'user_viewed' runtime/audit/app.jsonl | tail -20
```

| Evidence | Meaning |
|---|---|
| ModSecurity alert + HTTP 403 | WAF blocked the request inline (typical SQLi/XSS) |
| WAF access log alert, HTTP 200/401/404 | Request reached the app; detection is log-based |
| App audit `allowed=false` / `*_blocked` | Secure app rejected the action |
| App audit `admin_access` etc. | Action succeeded in secure mode — treat as high priority |

## 4. Reproduce in the lab (only against lab hosts)

```sh
make smoke
./scripts/attacks.sh exploit --only A01 --expect any
```

Use `--only` with the relevant category code. Never point the scripts at
external systems.

## 5. Contain and fix

For a real environment: block the source at the edge, rotate any exposed
secrets (see A02 debug output, A08 admin secret), and disable the vulnerable
route. In this lab the fix is the matching secure-mode control:

```sh
make reset && APP_MODE=secure make up
APP_MODE=secure make smoke
APP_MODE=secure ./scripts/attacks.sh exploit --expect blocked
```

## 6. Verify detection and false positives

```sh
make reset && APP_MODE=secure make up
APP_MODE=secure make benign-waf && python3 detections/detect.py --expect clean
APP_MODE=secure make attack-waf && python3 detections/detect.py --expect alerts
```

Benign traffic must stay at 0 alerts while attack traffic still raises alerts.
The full automated check is `make verify`.

## 7. Update the evidence

After a real fix and verification run:

```sh
make verify
make evidence
```

Review the diff under `docs/evidence/` and commit the regenerated pages.

## Escalation notes for production

- Do not paste real secrets or tokens into tickets; redact headers/cookies.
- Treat successful admin token use (A08), debug config exposure (A02) and
  account takeover via reset (A06) as incidents requiring credential rotation.
- Correlate with authentication and infrastructure logs outside this lab;
  this repository deliberately has no SIEM/NSM layer.
