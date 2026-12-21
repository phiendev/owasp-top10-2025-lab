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

## Design decisions

- **WAF in front, app still directly reachable from the lab network.** WAF
  traffic generates `waf-access` and `modsecurity` logs for detection demos;
  direct-to-app traffic lets ZAP and the `--out` exploit run inspect the app
  without CRS interference. The host cannot reach the app at all.
- **Mode is fixed at container start.** `APP_MODE` is a build arg selecting
  `requirements-secure.txt` and runtime env selecting the control branches.
  Switching modes requires `make reset` so the SQLite volume is reseeded with
  hashes and lockout rows appropriate to the new mode.
- **Log snapshots per phase.** `scripts/verify.py` copies only the bytes
  appended to each log during benign traffic and then during attack traffic.
  This keeps the benign baseline at exactly 0 alerts even though the exploit
  suite and smoke test run in the same container session.
- **App audit logging only in secure mode.** That contrast is the A09 lesson:
  vulnerable mode relies on WAF logs; secure mode adds JSON audit events that
  the same detection rules consume.
- **Internal service only on `internal-net`.** The app has two network
  interfaces so SSRF is the only path from `lab-net` to `internal:8080`;
  secure mode blocks it with a host:port allowlist and disabled redirects.
- **Pinned scanner images.** Semgrep, Trivy, Gitleaks and ZAP versions are
  fixed in `scripts/scan.py` for reproducible scans and cached locally.

## Verification and CI

`make verify` is the single before/after entry point; it asserts every gate
and fails on the first regression. GitHub Actions
(`.github/workflows/ci.yml`) mirrors it in three jobs:

| Job | What it runs |
|---|---|
| `tests` | `py_compile`, `bash -n`, detection / scan / report self-tests |
| `static-scans` | `make scan-sast`, `make scan-sca`, `make scan-secrets` (full git history) |
| `verify` | full `make verify` (vulnerable then secure), uploads `runtime/reports/` + `runtime/verify/` |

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
