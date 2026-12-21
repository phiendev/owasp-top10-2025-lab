# OWASP Top 10:2025 Web Application Security Lab

A local web application security lab covering all ten categories of the
**OWASP Top 10:2025**: a deliberately vulnerable Flask app with a matching
fixed (`secure`) mode, real exploit scripts, attack detection, DevSecOps scans
and automated before/after verification.

**attack scripts → vulnerable app (exploited) → detections (audit log + WAF)
→ secure app (blocked) → `make verify` + evidence**

> Work in progress: app, exploits, detections, secure mode, security scans and
> the before/after verification are in place; published evidence and final docs
> are added in later steps.

## OWASP Top 10:2025 coverage (planned)

| Category | Lab feature | Exploit demo |
|---|---|---|
| A01 Broken Access Control | `/api/users/<id>`, `/fetch?url=` | IDOR to read another user, SSRF to internal service |
| A02 Security Misconfiguration | `/debug/config`, response headers | config/secret leak, missing security headers |
| A03 Software Supply Chain Failures | `requirements.txt` used by app | outdated `requests` flagged by Trivy |
| A04 Cryptographic Failures | registration/login hashes, cookies | unsalted MD5, insecure cookie flags |
| A05 Injection | `/search`, `/comments` | SQL injection, stored XSS |
| A06 Insecure Design | `/reset/request`, `/reset/confirm` | predictable reset token |
| A07 Authentication Failures | `/login`, `/register` | brute force without lockout |
| A08 Software or Data Integrity Failures | `/token`, `/admin` | unsigned token accepted |
| A09 Security Logging & Alerting Failures | audit log + alert rules | attacks logged and alerted; benign has zero alerts |
| A10 Mishandling of Exceptional Conditions | `/divide`, error handler | stack trace leak / fail-open |

## Quick start

```sh
make up             # build and start app, internal service, WAF and attacker
make smoke          # check every category endpoint from the attacker container
make exploit        # run the ten OWASP Top 10:2025 exploits (vulnerable mode)
make benign         # run normal user traffic (false-positive baseline)
make attacks        # exploit + benign (direct to app)
make benign-waf     # normal user traffic through the ModSecurity WAF
make attack-waf     # attack traffic through the WAF (CRS blocks SQLi/XSS)
make detect         # run detection rules over WAF and app audit logs
make test-detections
make scan           # Semgrep SAST + Trivy SCA + Gitleaks secret scan
make scan-sast      # Semgrep local rules over app/
make scan-sca       # Trivy: vulnerable requirements flagged, secure clean
make scan-secrets   # Gitleaks over git history
make scan-dast      # ZAP baseline against the running app (A02 headers)
make test-scans
make verify         # full vulnerable/secure run + matrix report
make test-report
make down           # stop, keep runtime logs
make reset          # stop, delete volumes and logs (reports are kept)
```

Detection demo with a clean false-positive baseline:

```sh
make reset && make up
make benign-waf && python3 detections/detect.py --expect clean
make attack-waf && python3 detections/detect.py --expect alerts
```

Secure mode (switching modes rebuilds the app image and reseeds the DB, so
reset first):

```sh
make reset && APP_MODE=secure make up
APP_MODE=secure make smoke
APP_MODE=secure ./scripts/attacks.sh exploit --expect blocked
APP_MODE=secure ./scripts/attacks.sh benign
APP_MODE=secure make benign-waf && python3 detections/detect.py --expect clean
APP_MODE=secure make attack-waf && python3 detections/detect.py --expect alerts
```

DevSecOps scans (`runtime/reports/` holds the generated JSON/HTML reports):

- **SAST** — Semgrep runs seven local rules in `security/semgrep/rules.yml`
  covering A01, A02, A04, A05, A06, A08 and A10.
- **SCA** — Trivy flags the outdated `requests==2.25.1` in
  `app/requirements.txt` and expects zero findings for
  `app/requirements-secure.txt` (A03).
- **Secrets** — Gitleaks scans git history with
  `security/gitleaks/gitleaks.toml`; lab demo values and runtime artifacts are
  allowlisted.
- **DAST** — ZAP baseline scans the running app and checks the A02 security
  header alerts: present in vulnerable mode, gone in secure mode:
  `make scan-dast` (vulnerable) and `APP_MODE=secure make scan-dast` (secure).
- **CI** — `.github/workflows/ci.yml` runs the self-tests, the static scans and
  the full `make verify` before/after run (artifacts uploaded) on GitHub Actions.

Verification (`make verify`):

- Runs the static scans, then boots vulnerable mode and secure mode in turn.
- In each mode: smoke test, benign traffic through the WAF (0 alerts), attack
  traffic through the WAF (alerts), the exploit suite (`exploited` vs
  `blocked`), the ZAP baseline scan and the detection rules over phase-specific
  log snapshots.
- Writes `runtime/reports/owasp-top10-matrix.md` / `.json` with the category
  matrix and gate summary, plus the raw artifacts under `runtime/verify/`.
- `make test-report` runs the assert-based self-checks for the report builder.

The lab is uncommitted work in progress; published evidence and final docs are
added in later steps.

## Planned architecture

```text
 attacker (curl/python exploit scripts)
              │
              ▼
   waf (ModSecurity CRS, nginx)  ──► audit logs
              │
              ▼
   app (Flask + SQLite, APP_MODE=vulnerable|secure) ──► JSON audit log
              │
              ▼
   detections (Python rules) + scripts/report
```

## Planned components

| Component | Role |
|---|---|
| `app` | Flask + SQLite app with `APP_MODE=vulnerable` and `APP_MODE=secure` |
| `attacker` | Runtime for attack scripts (curl, Python) targeting only lab hosts |
| `waf` | ModSecurity + OWASP CRS in front of the app (detection layer) |
| `detections/` | Detection rules over app audit logs and WAF logs |
| `security/` | Semgrep rules, Gitleaks config and WAF log configuration |
| `scripts/` | Lifecycle, exploits, benign traffic, reports, verify, evidence |
| `docs/` | Architecture, OWASP mapping, detections, evidence, triage runbook |

## Detection and DevSecOps tooling

- Detection: app JSON audit log + rule-based alerting; ModSecurity CRS (nginx).
- SAST: Semgrep with local rules (`make scan-sast`).
- SCA: Trivy (filesystem / `requirements.txt`, `make scan-sca`).
- Secret scan: Gitleaks (`make scan-secrets`).
- DAST: ZAP baseline scan (`make scan-dast`, needs the lab running).
- CI: GitHub Actions running self-tests, static scans and a DAST job.

## Planned stack (pinned images from step 0 spike)

- `python:3.12-alpine` (app base; Flask 3.1.3 + SQLite)
- `owasp/modsecurity-crs:4.25.2-nginx-alpine-lts` (WAF)
- `semgrep/semgrep:1.190.0`, `aquasec/trivy:0.77.0`,
  `ghcr.io/gitleaks/gitleaks:v8.29.1`, `zaproxy/zap-stable:2.17.1`
- No ELK stack and no network-sensor capture: this project is application-layer
  web security (Projects 2 and 3 cover SIEM and network NSM).

## Repository layout

```text
app/           Flask app (vulnerable + secure modes)
attacker/      attacker container image
detections/    detection rules and alerting
security/      semgrep / trivy / gitleaks / zap configuration
scripts/       lifecycle, exploits, scanning, report, verify, evidence
docs/          architecture, OWASP mapping, detections, evidence, runbook
.env.example   demo app settings and fake credentials (.env is git-ignored)
```

## Scope and limitations (planned)

- Local lab only; attack scripts target fixed lab addresses, no external targets.
- Demo credentials only; `.env` is git-ignored.
- The ModSecurity WAF blocks obvious SQLi/XSS inline; other attacks are
  detected from WAF access logs and (in secure mode) the app JSON audit log.
- ZAP baseline and Semgrep images are heavy; run sequentially.
- Evidence is generated from real runs; nothing fabricated.
