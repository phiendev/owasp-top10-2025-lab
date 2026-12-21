# Architecture

## Overview

The lab runs five containers on a local Docker network. A Flask app has two
modes (`vulnerable` and `secure`) and covers all ten OWASP Top 10:2025
categories. An nginx + OWASP ModSecurity CRS WAF provides detection in front
of the app, an attacker container runs the exploit and benign traffic scripts,
and a separate internal service exists only as an SSRF target.

```text
                  ┌──────────────────────────────┐
                  │  attacker (172.32.0.20)      │
                  │  exploit.py / benign.py      │
                  └───────┬──────────────┬───────┘
                          │ direct       │ via WAF (LAB_URL)
                          ▼              ▼
              ┌───────────────────┐   ┌─────────────────────────────┐
              │ app :8000         │◄──│ waf :8080 (ModSecurity CRS) │
              │ Flask + SQLite    │   │ logs: access.jsonl,         │
              │ APP_MODE=...      │   │       modsecurity.json      │
              └─────┬───────┬─────┘   └─────────────────────────────┘
              audit │       │ fetch
                    ▼       ▼
        runtime/audit/   ┌──────────────────────────┐
        app.jsonl        │ internal :8080            │
        (secure mode)    │ internal-net only         │
                         └──────────────────────────┘

  detections/detect.py  ← runtime/waf/* + runtime/audit/app.jsonl
  scripts/verify.py     → runs both modes, snapshots logs, scans app (ZAP)
  scripts/report.py     → before/after matrix
  scripts/evidence.py   → docs/evidence/ pages
```

## Components

| Component | Image / runtime | Role |
|---|---|---|
| `app` | `python:3.12-alpine` + Flask 3.1.3, SQLite | Vulnerable and secure web app; one route module per OWASP category |
| `waf` | `owasp/modsecurity-crs:4.25.2-nginx-alpine-lts` | Reverse proxy on `:8080`, ModSecurity CRS blocks obvious SQLi/XSS, JSON access and audit logs |
| `attacker` | `python:3.12-alpine` + curl | Runs `scripts/attacks/exploit.py` and `benign.py` from inside the lab network |
| `internal` | `python:3.12-alpine` `http.server` | Internal-only service serving `internal/secret.txt`; SSRF target (A01) |
| scan tools | Semgrep 1.190.0, Trivy 0.77.0, Gitleaks v8.29.1, ZAP 2.17.1 | SAST, SCA, secret scan and DAST in `scripts/scan.py` |

## Network

| Network | Subnet | Members |
|---|---|---|
| `lab-net` | `172.32.0.0/24` | attacker `.20`, app `.10`, waf `.30` |
| `internal-net` | `172.33.0.0/24` | app `.10`, internal `.20` |

The app has no published host port: traffic reaches it through the attacker
container or the WAF. `internal` is reachable only from the app (and from
containers attached to `internal-net`). ZAP joins `lab-net` at scan time and
targets `http://app:8000`.

## Modes

`APP_MODE` is set when the app image is built and when the container starts:

| | `vulnerable` (default) | `secure` |
|---|---|---|
| Requirements | `app/requirements.txt` (`requests==2.25.1`) | `app/requirements-secure.txt` (`requests==2.34.2`) |
| Access control | No session/owner check, unrestricted `/fetch` | Session + owner/admin check, SSRF allowlist (`APP_FETCH_ALLOWLIST`, default `app:8000`), no redirects |
| Misconfiguration | `/debug/config` returns secrets, no security headers | `/debug/config` returns 404, baseline headers incl. CSP |
| Crypto | Unsalted MD5, no cookie flags | PBKDF2-SHA256 (600k), hashes not returned, HttpOnly/Secure/SameSite=Lax |
| Injection | Formatted SQL, unescaped comments | Bound SQL parameters, HTML-escaped comments |
| Reset flow | Predictable token returned in HTTP, 1h TTL | Random token stored hashed, 15 min TTL, single use, never returned |
| Authentication | No lockout | 5 failed logins / username / 15 min → HTTP 429 |
| Token integrity | Signature not checked | Full HMAC-SHA256 check with constant-time compare |
| Audit logging | No app audit events | JSON audit log appended to `runtime/audit/app.jsonl` |
| Errors | Traceback in HTTP 500 | Input validation 400, generic JSON 500 |

Switching modes rebuilds the app image and reseeds the SQLite volume, so reset
first:

```sh
make reset && APP_MODE=secure make up
```

An explicit `APP_MODE` on the command line overrides the git-ignored `.env`
file (`scripts/lib.sh`).

## Data flow and verification

1. `make up` starts the lab; `make smoke` checks all endpoints from the
   attacker container.
2. `make exploit` and `make benign` send traffic directly to the app;
   `make attack-waf` and `make benign-waf` send it through the WAF
   (`LAB_URL=http://waf:8080`).
3. The WAF writes `runtime/waf/access.jsonl` and `runtime/waf/modsecurity.json`;
   the secure app writes `runtime/audit/app.jsonl`.
4. `detections/detect.py` reads the three log sources and writes alerts.
5. `make scan` runs Semgrep, Trivy and Gitleaks; `make scan-dast` runs ZAP
   baseline against the running app.
6. `make verify` runs the static scans, boots vulnerable mode, repeats smoke,
   benign/attack detection, exploit suite and ZAP, then does the same in
   secure mode. Log snapshots isolate benign and attack phases.
7. `scripts/report.py` validates the artifacts and writes
   `runtime/reports/owasp-top10-matrix.{md,json}`.
8. `make evidence` renders the committed pages under `docs/evidence/` from the
   latest real run.

## Runtime artifacts

`runtime/` is git-ignored. `make reset` removes volumes and logs but keeps
`runtime/reports/` and the Trivy cache.

| Path | Written by | Contents |
|---|---|---|
| `runtime/waf/access.jsonl` | nginx | JSON access log for every proxied request |
| `runtime/waf/modsecurity.json` | ModSecurity | JSON audit entries for blocked requests |
| `runtime/audit/app.jsonl` | app (secure mode) | JSON security audit events |
| `runtime/reports/` | scans, ZAP, report | `semgrep.json`, `trivy-*.json`, `gitleaks.json`, `zap-*.{json,html,md}`, `owasp-top10-matrix.{md,json}` |
| `runtime/verify/` | `scripts/verify.py` | Per-mode exploit results, detection reports, log snapshots, `run.json` |
| `runtime/trivy-cache/` | Trivy | Vulnerability database cache |

## Local-only scope

- No host port is published for the app; all scripts target fixed lab DNS
  names (`app`, `waf`, `internal`) inside the Compose network.
- `.env` is git-ignored and created from `.env.example` on first run; all
  credentials are demo values.
- No ELK stack and no network-sensor capture: this lab focuses on
  application-layer web security, with alerting via the Python detection rules
  and WAF logs.
