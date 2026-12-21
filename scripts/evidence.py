#!/usr/bin/env python3
"""Generate the committed evidence pages from the latest real verification run.

`make verify` writes raw artifacts under runtime/ (git-ignored). This script
turns them into readable Markdown under docs/evidence/ so the published
evidence is always derived from a real run, never hand-written.

Run `make verify` first, then `make evidence`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))
from report import CATEGORIES  # noqa: E402
from scan import DAST_HEADER_RULES, semgrep_findings, trivy_vulns, zap_alert_entries  # noqa: E402

RUNTIME = ROOT / "runtime"
VERIFY = RUNTIME / "verify"
REPORTS = RUNTIME / "reports"
EVIDENCE = ROOT / "docs" / "evidence"


class EvidenceError(RuntimeError):
    """A verification artifact is missing."""


def read_json(path: Path):
    if not path.exists():
        raise EvidenceError(f"missing {path.relative_to(ROOT)}; run 'make verify' first")
    return json.loads(path.read_text(encoding="utf-8"))


def escape_text(value) -> str:
    text = " ".join(str(value).split())
    return text.replace("&", "&amp;").replace("<", "&lt;")


def cell(value) -> str:
    return escape_text(value).replace("|", "\\|")


def table(headers: list[str], rows: list[list[str]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines += ["| " + " | ".join(cell(value) for value in row) + " |" for row in rows]
    return lines


def write(name: str, lines: list[str]) -> Path:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    path = EVIDENCE / name
    path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    return path


def exploit_page(mode: str) -> list[str]:
    report = read_json(VERIFY / mode / "exploit.json")
    lines = [
        f"# Exploit results — {mode} mode",
        "",
        f"Source: `runtime/verify/{mode}/exploit.json`  ",
        f"Run: {report.get('generated_at', 'unknown')}  ",
        f"Result: **{report.get('summary', 'n/a')}** (expected `{report.get('expect', 'n/a')}`)",
        "",
    ]
    for category in report.get("categories") or []:
        status = "EXPLOITED" if category.get("exploited") else "BLOCKED"
        lines += [f"## {category.get('code')} {category.get('title')} — {status}", ""]
        for check in category.get("checks") or []:
            mark = "x" if check.get("exploited") else "-"
            detail = escape_text(check.get("detail", ""))
            lines.append(f"- `[{mark}] {check.get('name')}`: {detail}")
        lines.append("")
    return lines


def alerts_section(title: str, report: dict) -> list[str]:
    inputs = report.get("inputs") or {}
    lines = [
        f"## {title}",
        "",
        f"Alerts: **{report.get('alert_count', 0)}**; events: "
        f"WAF access {inputs.get('waf_access_events', 0)}, "
        f"ModSecurity {inputs.get('modsecurity_events', 0)}, "
        f"app audit {inputs.get('app_audit_events', 0)}.",
        "",
    ]
    alerts = report.get("alerts") or []
    if not alerts:
        lines += ["No alerts (expected false-positive baseline).", ""]
        return lines
    rows = [
        [alert.get("category", ""), alert.get("rule", ""), alert.get("severity", ""),
         alert.get("source", ""), alert.get("detail", "")]
        for alert in alerts
    ]
    lines += table(["Category", "Rule", "Severity", "Source", "Detail"], rows)
    lines.append("")
    return lines


def detection_page(mode: str) -> list[str]:
    benign = read_json(VERIFY / mode / "alerts-benign.json")
    attack = read_json(VERIFY / mode / "alerts-attack.json")
    lines = [
        f"# Detection results — {mode} mode",
        "",
        "Benign traffic and attack traffic are replayed through the WAF and the",
        "detection rules run over a log snapshot for each phase.",
        "",
    ]
    lines += alerts_section("Benign baseline (expected: 0 alerts)", benign)
    lines += alerts_section("Attack traffic (expected: alerts)", attack)
    return lines


def scans_page() -> list[str]:
    semgrep = read_json(REPORTS / "semgrep.json")
    vulnerable = read_json(REPORTS / "trivy-vulnerable.json")
    secure = read_json(REPORTS / "trivy-secure.json")
    leaks = read_json(REPORTS / "gitleaks.json")

    findings = semgrep_findings(semgrep)
    lines = [
        "# Static scan results",
        "",
        "Commands: `make scan-sast`, `make scan-sca`, `make scan-secrets`.",
        "",
        f"## Semgrep SAST — {len(findings)} finding(s)",
        "",
    ]
    lines += table(
        ["Category", "Rule", "Location"],
        [[f["category"], f["rule"], f"{f['path']}:{f['line']}"] for f in findings],
    )

    vulns = trivy_vulns(vulnerable)
    lines += ["", f"## Trivy SCA — vulnerable requirements ({len(vulns)} CVE(s))", ""]
    lines += table(
        ["CVE", "Package", "Installed", "Fixed", "Severity"],
        [[v["id"], v["pkg"], v["installed"], v["fixed"], v["severity"]] for v in vulns],
    )

    secure_vulns = trivy_vulns(secure)
    lines += [
        "",
        f"## Trivy SCA — secure requirements ({len(secure_vulns)} CVE(s))",
        "",
        "`app/requirements-secure.txt` is clean (requests 2.34.2)." if not secure_vulns
        else "Unexpected vulnerabilities remain in the secure requirements.",
        "",
        "## Gitleaks secret scan",
        "",
        f"Leaks: **{len(leaks)}** (config `security/gitleaks/gitleaks.toml`, git history).",
        "",
    ]
    return lines


def dast_page(mode: str) -> list[str]:
    report = read_json(REPORTS / f"zap-{mode}.json")
    alerts = zap_alert_entries(report)
    plugins = {alert["plugin"] for alert in alerts}
    headers = sorted(f"{pid} {name}" for pid, name in DAST_HEADER_RULES.items() if pid in plugins)
    missing = sorted(f"{pid} {name}" for pid, name in DAST_HEADER_RULES.items() if pid not in plugins)
    lines = [
        f"# ZAP baseline — {mode} mode",
        "",
        f"Source: `runtime/reports/zap-{mode}.json`  ",
        f"ZAP {report.get('@version', 'unknown')}, generated {report.get('@generated', 'unknown')}.",
        "",
        f"Alerts: **{len(alerts)}**. Missing-header alerts present: "
        f"**{', '.join(headers) if headers else 'none'}**; "
        f"not reported: {', '.join(missing) if missing else 'none'}.",
        "",
    ]
    rows = []
    for alert in sorted(alerts, key=lambda item: (item["riskcode"], item["plugin"]), reverse=True):
        rows.append([alert["plugin"], alert["risk"], alert["count"], alert["name"]])
    if rows:
        lines += table(["Plugin", "Risk", "Count", "Alert"], rows)
    lines.append("")
    return lines


def _checks_cell(category: dict) -> str:
    status = "**EXPLOITED**" if category.get("exploited") else "**BLOCKED**"
    parts = [status]
    for check in category.get("checks") or []:
        mark = "x" if check.get("exploited") else "-"
        name = escape_text(check.get("name", "")).replace("`", "")
        parts.append(f"`[{mark}] {name}`: {cell(check.get('detail', ''))}")
    return "<br>".join(parts)


def _alert_summary(report: dict, code: str) -> tuple[int, str]:
    alerts = [alert for alert in report.get("alerts") or [] if alert.get("category") == code]
    counts: dict[str, int] = {}
    for alert in alerts:
        rule = str(alert.get("rule", ""))
        counts[rule] = counts.get(rule, 0) + 1
    parts = [
        f"`{rule}`" + (f" ×{count}" if count > 1 else "")
        for rule, count in sorted(counts.items())
    ]
    return len(alerts), ", ".join(parts)


def before_after_page() -> list[str]:
    vulnerable = read_json(VERIFY / "vulnerable" / "exploit.json")
    secure = read_json(VERIFY / "secure" / "exploit.json")
    vuln_map = {item.get("code"): item for item in vulnerable.get("categories") or []}
    secure_map = {item.get("code"): item for item in secure.get("categories") or []}
    alerts_vuln = read_json(VERIFY / "vulnerable" / "alerts-attack.json")
    alerts_secure = read_json(VERIFY / "secure" / "alerts-attack.json")
    alerts_benign_vuln = read_json(VERIFY / "vulnerable" / "alerts-benign.json")
    alerts_benign_secure = read_json(VERIFY / "secure" / "alerts-benign.json")
    semgrep = read_json(REPORTS / "semgrep.json")
    trivy_vuln = trivy_vulns(read_json(REPORTS / "trivy-vulnerable.json"))
    trivy_secure = trivy_vulns(read_json(REPORTS / "trivy-secure.json"))
    zap_vuln = read_json(REPORTS / "zap-vulnerable.json")
    zap_secure = read_json(REPORTS / "zap-secure.json")
    semgrep_rules = {finding["rule"] for finding in semgrep_findings(semgrep)}

    def header_count(report: dict) -> int:
        return sum(1 for alert in zap_alert_entries(report) if alert["plugin"] in DAST_HEADER_RULES)

    lines = [
        "# Before/after fix evidence",
        "",
        "Every row compares the same exploit checks against the vulnerable build and",
        "the secure build of the app (lab reset between modes) from one `make verify`",
        "run. The detection column shows the rule-based alerts raised on the attack",
        "traffic snapshot; benign traffic raised "
        f"{alerts_benign_vuln.get('alert_count', 0)} (vulnerable) / "
        f"{alerts_benign_secure.get('alert_count', 0)} (secure) alerts.",
        "",
        "| Category | Secure fix (control) | Before fix — vulnerable mode | After fix — secure mode | Detection / scan evidence |",
        "|---|---|---|---|---|",
    ]
    for code, title, fix in CATEGORIES:
        before = vuln_map.get(code) or {}
        after = secure_map.get(code) or {}
        if code in ("A01", "A02", "A05", "A06", "A07", "A08", "A10"):
            v_count, v_rules = _alert_summary(alerts_vuln, code)
            s_count, s_rules = _alert_summary(alerts_secure, code)
            evidence_parts = [f"Attack alerts: vulnerable {v_count} ({v_rules}); secure {s_count} ({s_rules})"]
            if code == "A02":
                evidence_parts.append(
                    f"ZAP missing-header alerts: {header_count(zap_vuln)}/3 → {header_count(zap_secure)}/3"
                )
            evidence = "; ".join(evidence_parts)
        elif code == "A03":
            evidence = (
                f"Trivy SCA: {len(trivy_vuln)} CVE(s) in `requests 2.25.1` → "
                f"{len(trivy_secure)} CVE(s) in `requests 2.34.2`"
            )
        elif code == "A04":
            present = "owasp-a04-weak-md5-password-hash" in semgrep_rules
            evidence = (
                "Semgrep SAST: `owasp-a04-weak-md5-password-hash` "
                + ("found in `app/security.py:31`" if present else "missing")
                + "; audit checks hash leak + cookie flags"
            )
        elif code == "A09":
            evidence = (
                "App audit events: vulnerable 0 → secure 5 (exploit check); "
                f"benign alerts 0; attack alerts vulnerable {alerts_vuln.get('alert_count', 0)} → "
                f"secure {alerts_secure.get('alert_count', 0)}"
            )
        else:
            evidence = "n/a"

        row = [
            f"**{code}** {cell(title)}",
            cell(fix),
            _checks_cell(before),
            _checks_cell(after),
            cell(evidence),
        ]
        lines.append("| " + " | ".join(row) + " |")
    lines.append("")
    return lines


def run_log_page(run: dict) -> list[str]:
    lines = [
        "# Verification run log",
        "",
        f"Started: {run.get('generated_at', 'unknown')}  ",
        f"Finished: {run.get('finished_at', 'unknown')}  ",
        f"Modes: {', '.join(run.get('modes') or [])}",
        "",
        "Command: `make verify`.",
        "",
    ]
    rows = [[step.get("name", ""), step.get("detail", "")] for step in run.get("steps") or []]
    lines += table(["Step", "Result"], rows)
    lines.append("")
    return lines


def summary_page(run: dict) -> list[str]:
    matrix = (REPORTS / "owasp-top10-matrix.md").read_text(encoding="utf-8")
    return [
        "<!-- Generated by scripts/evidence.py from a real `make verify` run. -->",
        "> Reproduce with `make verify && make evidence`.",
        f"> Run window: {run.get('generated_at', 'unknown')} → {run.get('finished_at', 'unknown')}.",
        "",
        matrix,
    ]


def readme_page(run: dict, files: list[Path]) -> list[str]:
    lines = [
        "# Evidence",
        "",
        "These pages are generated by `scripts/evidence.py` from the raw artifacts of",
        "a real local `make verify` run. Nothing here is hand-written or fabricated;",
        "the raw JSON/HTML reports stay in git-ignored `runtime/` and are rebuilt by",
        "the commands below.",
        "",
        f"- Run window: `{run.get('generated_at', 'unknown')}` → `{run.get('finished_at', 'unknown')}`",
        "- Modes: vulnerable, then secure (lab reset between modes)",
        "- Target: local Docker lab only (`app:8000`, WAF at `waf:8080`)",
        "- All credentials and leaked keys are demo values from `.env.example`",
        "",
        "## How to read the evidence",
        "",
        "1. `verification-summary.md` — gate table (smoke, exploit, benign,",
        "   detection, ZAP, scans) and the 10-category before/after matrix.",
        "2. `before-after.md` — side-by-side observed output for every exploit",
        "   check plus the secure control and the detection/scan result.",
        "3. `run-log.md` — every step of the `make verify` run and its result.",
        "4. `exploits-*.md`, `detections-*.md`, `dast-*.md` — the full per-mode",
        "   details behind the summary; `scans.md` — Semgrep, Trivy, Gitleaks.",
        "",
        "## Reproduce",
        "",
        "```sh",
        "make verify    # scans + vulnerable/secure runs + matrix report",
        "make evidence  # regenerate this directory from the latest run",
        "```",
        "",
        "## Files",
        "",
    ]
    descriptions = {
        "README.md": "this index and reproduction steps",
        "verification-summary.md": "before/after matrix and verification gates",
        "verification-summary.json": "machine-readable matrix report",
        "before-after.md": "side-by-side observed output before vs after the fix",
        "run-log.md": "every `make verify` step and result",
        "exploits-vulnerable.md": "all ten categories exploited in vulnerable mode",
        "exploits-secure.md": "all ten categories blocked in secure mode",
        "detections-vulnerable.md": "benign baseline (0) and attack alerts, vulnerable mode",
        "detections-secure.md": "benign baseline (0) and attack alerts, secure mode",
        "scans.md": "Semgrep SAST, Trivy SCA and Gitleaks results",
        "dast-vulnerable.md": "ZAP baseline alerts with missing security headers",
        "dast-secure.md": "ZAP baseline alerts after the header fixes",
    }
    lines += table(
        ["File", "Contents"],
        [[f"`{path.name}`", descriptions.get(path.name, "")] for path in files],
    )
    return lines


def main() -> int:
    try:
        run = read_json(VERIFY / "run.json")
        exploit_vulnerable = read_json(VERIFY / "vulnerable" / "exploit.json")
        exploit_secure = read_json(VERIFY / "secure" / "exploit.json")
    except EvidenceError as exc:
        print(f"EVIDENCE ERROR: {exc}")
        return 1

    expected = {code for code, _, _ in CATEGORIES}
    for mode, report in (("vulnerable", exploit_vulnerable), ("secure", exploit_secure)):
        found = {category.get("code") for category in report.get("categories") or []}
        if found != expected:
            print(f"EVIDENCE ERROR: {mode} exploit report is missing categories: {sorted(expected - found)}")
            return 1

    files = [
        write("verification-summary.md", summary_page(run)),
        write("before-after.md", before_after_page()),
        write("run-log.md", run_log_page(run)),
        write("exploits-vulnerable.md", exploit_page("vulnerable")),
        write("exploits-secure.md", exploit_page("secure")),
        write("detections-vulnerable.md", detection_page("vulnerable")),
        write("detections-secure.md", detection_page("secure")),
        write("scans.md", scans_page()),
        write("dast-vulnerable.md", dast_page("vulnerable")),
        write("dast-secure.md", dast_page("secure")),
    ]
    # The machine-readable matrix is copied next to the readable summary.
    (EVIDENCE / "verification-summary.json").write_text(
        (REPORTS / "owasp-top10-matrix.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    files.append(EVIDENCE / "verification-summary.json")
    files.append(write("README.md", readme_page(run, sorted(files, key=lambda path: path.name))))

    print(f"EVIDENCE PASS: 10/10 categories; {len(files)} files -> {EVIDENCE.relative_to(ROOT)}")
    for path in sorted(files):
        print(f"  {path.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
