# OWASP Top 10:2025 Web Application Security Lab

A local web application security lab covering all ten categories of the
**OWASP Top 10:2025**: a deliberately vulnerable Flask app with a matching
fixed (`secure`) mode, real exploit scripts, attack detection, DevSecOps scans
and automated before/after verification.

**attack scripts → vulnerable app (exploited) → detections (audit log + WAF)
→ secure app (blocked) → `make verify` + evidence**

> Work in progress: repo skeleton first; app, exploits, detections, secure
> mode, security scans, verification, evidence and docs are built step by step.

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
make down           # stop, keep runtime logs
make reset          # stop and delete volumes and runtime logs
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

The lab is uncommitted work in progress; exploits, detections, secure mode,
DevSecOps scans, verification and evidence are added in later steps.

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
| `security/` | Semgrep, Trivy, Gitleaks and ZAP configuration |
| `scripts/` | Lifecycle, exploits, benign traffic, reports, verify, evidence |
| `docs/` | Architecture, OWASP mapping, detections, evidence, triage runbook |

## Planned detection and DevSecOps tooling

- Detection: app JSON audit log + rule-based alerting; ModSecurity CRS (nginx).
- SAST: Semgrep with local rules.
- SCA: Trivy (filesystem / `requirements.txt`).
- Secret scan: Gitleaks.
- DAST: ZAP baseline scan (run separately / in CI).
- CI: GitHub Actions running security scans and tests.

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
