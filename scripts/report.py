#!/usr/bin/env python3
"""Build the OWASP Top 10:2025 before/after verification report.

Reads the structured artifacts written by `scripts/verify.py`, validates that
the vulnerable and secure runs agree, writes the Markdown/JSON matrix under
runtime/reports/ and prints the Markdown report.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))
from scan import (  # noqa: E402
    DAST_HEADER_RULES,
    semgrep_findings,
    trivy_vulns,
    zap_alert_entries,
)

REQUIRED_ARTIFACTS = {
    "exploit_vulnerable": "verify/vulnerable/exploit.json",
    "exploit_secure": "verify/secure/exploit.json",
    "alerts_benign_vulnerable": "verify/vulnerable/alerts-benign.json",
    "alerts_attack_vulnerable": "verify/vulnerable/alerts-attack.json",
    "alerts_benign_secure": "verify/secure/alerts-benign.json",
    "alerts_attack_secure": "verify/secure/alerts-attack.json",
    "run": "verify/run.json",
    "semgrep": "reports/semgrep.json",
    "trivy_vulnerable": "reports/trivy-vulnerable.json",
    "trivy_secure": "reports/trivy-secure.json",
    "gitleaks": "reports/gitleaks.json",
    "zap_vulnerable": "reports/zap-vulnerable.json",
    "zap_secure": "reports/zap-secure.json",
}

CATEGORIES = [
    ("A01", "Broken Access Control",
     "Session + owner/admin check; SSRF allowlist (app:8000), no redirects"),
    ("A02", "Security Misconfiguration",
     "Debug endpoint returns 404; baseline security headers including CSP"),
    ("A03", "Software Supply Chain Failures",
     "requirements-secure.txt pins requests 2.34.2 (patched)"),
    ("A04", "Cryptographic Failures",
     "PBKDF2-SHA256 600k; no hashes returned; HttpOnly/Secure/SameSite cookies"),
    ("A05", "Injection",
     "Bound SQL parameters; HTML-escaped comments"),
    ("A06", "Insecure Design",
     "Random reset token stored hashed, 15 min TTL, single use"),
    ("A07", "Authentication Failures",
     "Per-user lockout: 5 failures / 15 min -> 429"),
    ("A08", "Software or Data Integrity Failures",
     "Full HMAC-SHA256 signature check with constant-time compare"),
    ("A09", "Security Logging & Alerting Failures",
     "JSON audit log in secure mode; detection rules + alerting"),
    ("A10", "Mishandling of Exceptional Conditions",
     "Input validation (400); generic 500 JSON, no traceback"),
]

ALERT_CATEGORIES = {"A01", "A02", "A05", "A06", "A07", "A08", "A10"}


class ReportError(RuntimeError):
    """An artifact is missing or the verification results disagree."""


def display_path(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def load_artifacts(runtime: Path) -> dict:
    artifacts: dict = {}
    missing = []
    for key, relative in REQUIRED_ARTIFACTS.items():
        path = runtime / relative
        if not path.exists():
            missing.append(str(path))
            continue
        artifacts[key] = json.loads(path.read_text(encoding="utf-8"))
    if missing:
        raise ReportError(
            "missing verification artifacts (run 'make verify' first): " + ", ".join(missing)
        )
    artifacts["_paths"] = {
        key: display_path(runtime / relative)
        for key, relative in REQUIRED_ARTIFACTS.items()
    }
    return artifacts


def exploit_categories(exploit_report: dict) -> dict[str, dict]:
    return {
        category.get("code"): category
        for category in exploit_report.get("categories") or []
    }


def validate_artifacts(artifacts: dict) -> list[str]:
    problems: list[str] = []
    codes = [code for code, _, _ in CATEGORIES]
    vuln_map = exploit_categories(artifacts.get("exploit_vulnerable") or {})
    secure_map = exploit_categories(artifacts.get("exploit_secure") or {})

    for code in codes:
        if code not in vuln_map:
            problems.append(f"exploit_vulnerable: missing {code}")
        elif not vuln_map[code].get("exploited"):
            problems.append(f"{code}: not exploited in vulnerable mode")
        if code not in secure_map:
            problems.append(f"exploit_secure: missing {code}")
        elif secure_map[code].get("exploited"):
            problems.append(f"{code}: still exploited in secure mode")

    for key in ("alerts_benign_vulnerable", "alerts_benign_secure"):
        count = (artifacts.get(key) or {}).get("alert_count", -1)
        if count != 0:
            problems.append(f"{key}: expected 0 alerts, got {count}")
    for key in ("alerts_attack_vulnerable", "alerts_attack_secure"):
        count = (artifacts.get(key) or {}).get("alert_count", 0)
        if count <= 0:
            problems.append(f"{key}: expected attack alerts, got {count}")
    return problems


def _exploit_cell(category: dict | None, mode: str) -> str:
    if category is None:
        return "n/a"
    checks = category.get("checks") or []
    exploited = [check["name"] for check in checks if check.get("exploited")]
    if mode == "vulnerable":
        return f"EXPLOITED ({', '.join(exploited)})" if exploited else "not exploited"
    if exploited:
        return f"STILL EXPLOITED ({', '.join(exploited)})"
    return f"BLOCKED (0/{len(checks)} checks)"


def _detection_cell(code: str, artifacts: dict) -> str:
    if code in ALERT_CATEGORIES:
        secure_attack = artifacts["alerts_attack_secure"]
        vulnerable_attack = artifacts["alerts_attack_vulnerable"]
        secure_alerts = [
            alert for alert in secure_attack.get("alerts") or [] if alert.get("category") == code
        ]
        vulnerable_alerts = [
            alert for alert in vulnerable_attack.get("alerts") or [] if alert.get("category") == code
        ]
        sources = sorted({str(alert.get("source")) for alert in secure_alerts})
        parts = [f"secure attack: {len(secure_alerts)} alert(s) ({', '.join(sources)})"]
        parts.append(f"vulnerable attack: {len(vulnerable_alerts)} alert(s)")
        parts.append("benign: 0")
        return "; ".join(parts)

    if code == "A03":
        vuln_vulns = trivy_vulns(artifacts["trivy_vulnerable"])
        secure_vulns = trivy_vulns(artifacts["trivy_secure"])
        packages = sorted({f"{v['pkg']} {v['installed']}" for v in vuln_vulns})
        return (
            f"Trivy SCA: {len(vuln_vulns)} CVE(s) in {', '.join(packages)}; "
            f"secure requirements: {len(secure_vulns)} CVE(s)"
        )

    if code == "A04":
        rules = {finding["rule"] for finding in semgrep_findings(artifacts["semgrep"])}
        rule = "owasp-a04-weak-md5-password-hash"
        state = "found" if rule in rules else "missing"
        return f"Semgrep SAST: {rule} ({state}); exploit checks weak hash and cookie flags"

    if code == "A09":
        vuln_inputs = artifacts["alerts_attack_vulnerable"].get("inputs") or {}
        secure_inputs = artifacts["alerts_attack_secure"].get("inputs") or {}
        return (
            f"Vulnerable audit events: {vuln_inputs.get('app_audit_events', 0)}; "
            f"secure audit events: {secure_inputs.get('app_audit_events', 0)}; "
            f"benign 0 alerts, secure attack {artifacts['alerts_attack_secure'].get('alert_count', 0)} alert(s)"
        )
    return "n/a"


def _zap_summary(report: dict, mode: str) -> str:
    alerts = zap_alert_entries(report)
    header_alerts = {a["plugin"] for a in alerts if a["plugin"] in DAST_HEADER_RULES}
    medium_high = sum(1 for a in alerts if a["riskcode"] >= 2)
    if mode == "vulnerable":
        return f"{len(alerts)} alert(s); {len(header_alerts)}/3 missing-header alerts"
    return (
        f"{len(alerts)} alert(s); {len(header_alerts)}/3 missing-header alerts; "
        f"{medium_high} medium/high"
    )


def _gate_rows(artifacts: dict) -> list[tuple[str, str, str]]:
    steps = {
        step.get("name"): step.get("detail", "")
        for step in (artifacts["run"].get("steps") or [])
    }
    semgrep_count = len(semgrep_findings(artifacts["semgrep"]))
    trivy_vuln_count = len(trivy_vulns(artifacts["trivy_vulnerable"]))
    trivy_secure_count = len(trivy_vulns(artifacts["trivy_secure"]))
    leaks = len(artifacts["gitleaks"] or [])
    return [
        ("Smoke test", steps.get("vulnerable.smoke", "n/a"), steps.get("secure.smoke", "n/a")),
        (
            "Exploit suite",
            artifacts["exploit_vulnerable"].get("summary", "n/a"),
            artifacts["exploit_secure"].get("summary", "n/a"),
        ),
        (
            "Benign traffic",
            steps.get("vulnerable.benign", "n/a"),
            steps.get("secure.benign", "n/a"),
        ),
        (
            "WAF benign detection",
            f"{artifacts['alerts_benign_vulnerable'].get('alert_count', 0)} alert(s)",
            f"{artifacts['alerts_benign_secure'].get('alert_count', 0)} alert(s)",
        ),
        (
            "WAF attack detection",
            f"{artifacts['alerts_attack_vulnerable'].get('alert_count', 0)} alert(s)",
            f"{artifacts['alerts_attack_secure'].get('alert_count', 0)} alert(s)",
        ),
        (
            "ZAP baseline",
            _zap_summary(artifacts["zap_vulnerable"], "vulnerable"),
            _zap_summary(artifacts["zap_secure"], "secure"),
        ),
        (
            "Static scans",
            f"Semgrep {semgrep_count} findings; Trivy {trivy_vuln_count} CVE(s); Gitleaks {leaks} leak(s)",
            f"Trivy requirements-secure.txt {trivy_secure_count} CVE(s)",
        ),
    ]


def build_report(artifacts: dict) -> dict:
    problems = validate_artifacts(artifacts)
    if problems:
        raise ReportError("; ".join(problems))

    vuln_map = exploit_categories(artifacts["exploit_vulnerable"])
    secure_map = exploit_categories(artifacts["exploit_secure"])
    rows = []
    for code, title, fix in CATEGORIES:
        rows.append({
            "code": code,
            "title": title,
            "vulnerable_exploit": _exploit_cell(vuln_map.get(code), "vulnerable"),
            "detection": _detection_cell(code, artifacts),
            "secure_fix": fix,
            "secure_verification": _exploit_cell(secure_map.get(code), "secure"),
        })

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "gates": [
            {"gate": gate, "vulnerable": vuln, "secure": secure}
            for gate, vuln, secure in _gate_rows(artifacts)
        ],
        "categories": rows,
        "artifacts": dict(sorted((artifacts.get("_paths") or {}).items())),
    }


def _md(value: str) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_markdown(report: dict) -> str:
    lines = [
        "# OWASP Top 10:2025 verification report",
        "",
        f"Generated: {report['generated_at']}",
        "",
        "## Verification gates",
        "",
        "| Gate | Vulnerable mode | Secure mode |",
        "|---|---|---|",
    ]
    for row in report["gates"]:
        lines.append(f"| {_md(row['gate'])} | {_md(row['vulnerable'])} | {_md(row['secure'])} |")

    lines += [
        "",
        "## OWASP Top 10:2025 matrix",
        "",
        "| Category | Vulnerable exploit | Detection | Secure fix | Secure verification |",
        "|---|---|---|---|---|",
    ]
    for row in report["categories"]:
        lines.append(
            f"| {row['code']} {_md(row['title'])} | {_md(row['vulnerable_exploit'])} | "
            f"{_md(row['detection'])} | {_md(row['secure_fix'])} | "
            f"{_md(row['secure_verification'])} |"
        )

    if report.get("artifacts"):
        lines += ["", "## Evidence files", ""]
        for key, path in report["artifacts"].items():
            lines.append(f"- `{key}`: `{path}`")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the OWASP Top 10:2025 verification report.")
    parser.add_argument("--runtime", type=Path, default=ROOT / "runtime")
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--json", type=Path, default=None)
    args = parser.parse_args()

    out = args.out or args.runtime / "reports" / "owasp-top10-matrix.md"
    json_out = args.json or args.runtime / "reports" / "owasp-top10-matrix.json"
    try:
        artifacts = load_artifacts(args.runtime)
        report = build_report(artifacts)
    except (ReportError, json.JSONDecodeError, OSError) as exc:
        print(f"REPORT ERROR: {exc}")
        return 1

    markdown = render_markdown(report)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(markdown, encoding="utf-8")
    json_out.parent.mkdir(parents=True, exist_ok=True)
    json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(markdown)
    print(f"REPORT PASS: {len(report['categories'])}/10 categories; markdown: {out}; json: {json_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
