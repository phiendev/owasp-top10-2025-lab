#!/usr/bin/env python3
"""DevSecOps scans for the OWASP Top 10:2025 lab.

Subcommands:
  sast     Semgrep local rules over app/ (A01/A02/A04/A05/A06/A08/A10)
  sca      Trivy SCA: vulnerable requirements flagged, secure requirements clean (A03)
  secrets  Gitleaks over git history
  dast     ZAP baseline against the running app; checks the A02 headers
  all      static scans: sast, sca, secrets (DAST needs the lab running)

Every subcommand writes reports under runtime/reports/ and checks the scan
result against the expected before/after state for the current APP_MODE.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "runtime" / "reports"
TRIVY_CACHE = ROOT / "runtime" / "trivy-cache"

SEMGREP_IMAGE = "semgrep/semgrep:1.190.0"
TRIVY_IMAGE = "aquasec/trivy:0.77.0"
GITLEAKS_IMAGE = "ghcr.io/gitleaks/gitleaks:v8.29.1"
ZAP_IMAGE = "zaproxy/zap-stable:2.17.1"

EXPECTED_SAST_RULES = {
    "owasp-a01-ssrf-unrestricted-fetch",
    "owasp-a02-debug-endpoint-exposes-secrets",
    "owasp-a04-weak-md5-password-hash",
    "owasp-a05-sql-injection-formatted-query",
    "owasp-a06-predictable-reset-token",
    "owasp-a08-token-signature-check-mode-gated",
    "owasp-a10-traceback-in-response",
}

DAST_HEADER_RULES = {
    "10021": "X-Content-Type-Options",
    "10038": "Content-Security-Policy",
    "10063": "Permissions-Policy",
}


class ScanError(RuntimeError):
    """A scan tool failed to run or did not produce a report."""


def run(cmd: list[str], *, allow_codes: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, text=True, capture_output=True)
    if proc.returncode not in allow_codes:
        output = (proc.stdout + proc.stderr).strip()[-2000:]
        raise ScanError(f"command failed ({proc.returncode}): {' '.join(cmd)}\n{output}")
    return proc


def write_report(name: str, data) -> Path:
    REPORTS.mkdir(parents=True, exist_ok=True)
    path = REPORTS / name
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def fail_if(problems: list[str], tool: str) -> bool:
    if problems:
        print(f"RESULT: FAIL ({tool})")
        for problem in problems:
            print(f"  - {problem}")
        return False
    print(f"RESULT: PASS ({tool})")
    return True


# --- Semgrep SAST ---------------------------------------------------------------

def semgrep_findings(report: dict) -> list[dict]:
    findings = []
    for result in report.get("results") or []:
        metadata = (result.get("extra") or {}).get("metadata") or {}
        findings.append({
            "rule": str(result.get("check_id", "")).split(".")[-1],
            "category": str(metadata.get("category", "")),
            "path": result.get("path", ""),
            "line": (result.get("start") or {}).get("line", 0),
        })
    return sorted(findings, key=lambda f: (f["category"], f["rule"], f["path"], f["line"]))


def validate_sast(report: dict) -> list[str]:
    problems = []
    if report.get("errors"):
        problems.append(f"semgrep reported {len(report['errors'])} error(s)")
    counts = Counter(f["rule"] for f in semgrep_findings(report))
    expected = set(EXPECTED_SAST_RULES)
    missing = sorted(expected - set(counts))
    unexpected = sorted(set(counts) - expected)
    duplicates = sorted(rule for rule, count in counts.items() if rule in expected and count != 1)
    if missing:
        problems.append("missing rules: " + ", ".join(missing))
    if unexpected:
        problems.append("unexpected rules: " + ", ".join(unexpected))
    if duplicates:
        problems.append("rules not matched exactly once: " + ", ".join(duplicates))
    return problems


def scan_sast() -> bool:
    proc = run([
        "docker", "run", "--rm",
        "-v", f"{ROOT}:/src:ro", "-w", "/src",
        SEMGREP_IMAGE,
        "semgrep", "scan", "--config", "security/semgrep/rules.yml",
        "--metrics=off", "--quiet", "--json", "app",
    ])
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ScanError(f"could not parse Semgrep JSON: {exc}") from exc
    report_path = write_report("semgrep.json", report)
    findings = semgrep_findings(report)
    for finding in findings:
        print(f"  [{finding['category']}] {finding['rule']} {finding['path']}:{finding['line']}")
    print(f"  findings: {len(findings)}; report: {report_path}")
    return fail_if(validate_sast(report), "sast")


# --- Trivy SCA ------------------------------------------------------------------

def trivy_pip_parsed(report: dict) -> bool:
    return any(
        result.get("Type") == "pip"
        for result in report.get("Results") or []
    )


def trivy_vulns(report: dict) -> list[dict]:
    vulns = []
    for result in report.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            vulns.append({
                "id": vuln.get("VulnerabilityID"),
                "pkg": vuln.get("PkgName"),
                "installed": vuln.get("InstalledVersion"),
                "fixed": vuln.get("FixedVersion"),
                "severity": vuln.get("Severity"),
            })
    return sorted(vulns, key=lambda v: (v["id"] or "", v["pkg"] or ""))


def validate_sca(vulnerable_report: dict, secure_report: dict) -> list[str]:
    problems = []
    if not trivy_pip_parsed(vulnerable_report):
        problems.append("Trivy did not parse app/requirements.txt as a pip file")
    if not trivy_pip_parsed(secure_report):
        problems.append("Trivy did not parse app/requirements-secure.txt as a pip file")
    vulnerable = trivy_vulns(vulnerable_report)
    secure = trivy_vulns(secure_report)
    if not vulnerable:
        problems.append("expected vulnerabilities in app/requirements.txt, found 0")
    if secure:
        problems.append(f"expected 0 vulnerabilities in app/requirements-secure.txt, found {len(secure)}")
    return problems


def trivy_scan(target: Path, report_name: str) -> Path:
    out = REPORTS / report_name
    out.unlink(missing_ok=True)
    run([
        "docker", "run", "--rm",
        "-v", f"{ROOT}:/src",
        "-v", f"{TRIVY_CACHE}:/root/.cache/trivy",
        TRIVY_IMAGE,
        "fs", "--quiet", "--scanners", "vuln", "--format", "json",
        "--output", f"/src/{out.relative_to(ROOT)}",
        f"/src/{target.relative_to(ROOT)}",
    ])
    if not out.exists():
        raise ScanError(f"Trivy did not write {out}")
    return out


def scan_sca() -> bool:
    REPORTS.mkdir(parents=True, exist_ok=True)
    TRIVY_CACHE.mkdir(parents=True, exist_ok=True)
    vulnerable_path = trivy_scan(ROOT / "app" / "requirements.txt", "trivy-vulnerable.json")

    # Trivy's pip parser only recognises the filename requirements.txt; scan a
    # temporary copy of the secure requirements under that name.
    secure_dir = ROOT / "runtime" / "scan-secure"
    secure_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / "app" / "requirements-secure.txt", secure_dir / "requirements.txt")
    try:
        secure_path = trivy_scan(secure_dir, "trivy-secure.json")
    finally:
        shutil.rmtree(secure_dir, ignore_errors=True)

    vulnerable_report = json.loads(vulnerable_path.read_text(encoding="utf-8"))
    secure_report = json.loads(secure_path.read_text(encoding="utf-8"))
    vulnerable = trivy_vulns(vulnerable_report)
    secure = trivy_vulns(secure_report)

    print("  app/requirements.txt (vulnerable mode):")
    for vuln in vulnerable:
        print(f"    {vuln['severity']:7} {vuln['id']} {vuln['pkg']} {vuln['installed']} "
              f"(fixed {vuln['fixed']})")
    print(f"  app/requirements-secure.txt (secure mode): {len(secure)} finding(s)")
    print(f"  reports: {vulnerable_path}, {secure_path}")
    return fail_if(validate_sca(vulnerable_report, secure_report), "sca")


# --- Gitleaks secret scan -------------------------------------------------------

def validate_secrets(leaks: list[dict]) -> list[str]:
    if not leaks:
        return []
    details = ", ".join(
        f"{leak.get('RuleID', '?')} {leak.get('File', '?')}:{leak.get('StartLine', '?')}"
        for leak in leaks[:10]
    )
    return [f"{len(leaks)} secret leak(s) found: {details}"]


def scan_secrets() -> bool:
    REPORTS.mkdir(parents=True, exist_ok=True)
    out = REPORTS / "gitleaks.json"
    out.unlink(missing_ok=True)
    proc = run([
        "docker", "run", "--rm",
        "-v", f"{ROOT}:/src", "-w", "/src",
        GITLEAKS_IMAGE,
        "git", "--no-banner", "--redact", "--log-level", "error",
        "-c", "security/gitleaks/gitleaks.toml",
        "-f", "json", "-r", "/src/runtime/reports/gitleaks.json", "/src",
    ], allow_codes=(0, 1))
    if not out.exists():
        detail = (proc.stdout + proc.stderr).strip()[-1500:]
        raise ScanError(f"Gitleaks did not write {out}: {detail}")
    leaks = json.loads(out.read_text(encoding="utf-8") or "[]")
    print(f"  leaks: {len(leaks)}; report: {out}")
    return fail_if(validate_secrets(leaks), "secrets")


# --- ZAP baseline DAST ----------------------------------------------------------

def zap_alert_entries(report: dict) -> list[dict]:
    entries = []
    for site in report.get("site") or []:
        for alert in site.get("alerts") or []:
            entries.append({
                "plugin": str(alert.get("pluginid", "")),
                "name": alert.get("alert") or alert.get("name") or "",
                "risk": alert.get("riskdesc", ""),
                "riskcode": int(alert.get("riskcode") or 0),
                "count": alert.get("count") or len(alert.get("instances") or []),
            })
    return entries


def validate_dast(report: dict, mode: str) -> list[str]:
    plugins = {alert["plugin"] for alert in zap_alert_entries(report)}
    if mode == "secure":
        problems = []
        remaining = sorted(
            f"{pid} {name}" for pid, name in DAST_HEADER_RULES.items() if pid in plugins
        )
        if remaining:
            problems.append("secure scan still reports header alerts: " + ", ".join(remaining))
        serious = sorted(
            f"{alert['plugin']} {alert['name']}"
            for alert in zap_alert_entries(report)
            if alert["riskcode"] >= 2
        )
        if serious:
            problems.append("secure scan still reports medium/high alerts: " + ", ".join(serious))
        return problems
    missing = sorted(
        f"{pid} {name}" for pid, name in DAST_HEADER_RULES.items() if pid not in plugins
    )
    if missing:
        return ["vulnerable scan missing expected header alerts: " + ", ".join(missing)]
    return []


def app_container_info() -> tuple[str, str]:
    """Return (actual APP_MODE, compose lab network) for the running app."""
    proc = subprocess.run(["docker", "inspect", "owasp-app"], text=True, capture_output=True)
    if proc.returncode != 0:
        raise ScanError("lab app container 'owasp-app' is not running; run 'make up' first")
    data = json.loads(proc.stdout)[0]
    env = {}
    for item in (data.get("Config") or {}).get("Env") or []:
        if "=" in item:
            key, value = item.split("=", 1)
            env[key] = value
    mode = env.get("APP_MODE", "vulnerable").lower()
    networks = list(((data.get("NetworkSettings") or {}).get("Networks") or {}).keys())
    network = next((name for name in networks if name.endswith("_lab-net")), None)
    if network is None:
        network = next((name for name in networks if "internal" not in name), None)
    if network is None:
        raise ScanError(f"no lab network found on owasp-app (networks: {networks})")
    return mode, network


def scan_dast() -> bool:
    mode = os.environ.get("APP_MODE", "vulnerable").lower()
    if mode not in ("vulnerable", "secure"):
        raise ScanError(f"APP_MODE must be vulnerable or secure, got {mode!r}")
    actual_mode, network = app_container_info()
    if actual_mode != mode:
        raise ScanError(
            f"APP_MODE={mode} but the running app is {actual_mode}; "
            f"restart with 'make reset && APP_MODE={mode} make up'"
        )

    REPORTS.mkdir(parents=True, exist_ok=True)
    # The ZAP container runs as the unprivileged zap user and writes here.
    os.chmod(REPORTS, 0o777)
    json_name = f"zap-{mode}.json"
    report_path = REPORTS / json_name
    report_path.unlink(missing_ok=True)
    proc = run([
        "docker", "run", "--rm", "--network", network,
        "-v", f"{REPORTS}:/zap/wrk:rw",
        ZAP_IMAGE,
        "zap-baseline.py", "-t", "http://app:8000",
        "-J", json_name,
        "-r", f"zap-{mode}.html",
        "-w", f"zap-{mode}.md",
        "-I",
    ])
    if not report_path.exists():
        detail = (proc.stdout + proc.stderr).strip()[-1500:]
        raise ScanError(f"ZAP did not write {report_path}: {detail}")

    report = json.loads(report_path.read_text(encoding="utf-8"))
    alerts = zap_alert_entries(report)
    for alert in alerts:
        print(f"  [{alert['risk']}] {alert['plugin']} {alert['name']} x{alert['count']}")
    print(f"  alerts: {len(alerts)}; report: {report_path}")
    return fail_if(validate_dast(report, mode), f"dast ({mode})")


COMMANDS = {
    "sast": scan_sast,
    "sca": scan_sca,
    "secrets": scan_secrets,
    "dast": scan_dast,
}


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the OWASP Top 10:2025 lab DevSecOps scans.")
    parser.add_argument("command", choices=(*COMMANDS, "all"))
    args = parser.parse_args()

    names = list(COMMANDS) if args.command == "all" else [args.command]
    ok = True
    for name in names:
        print(f"== {name} ==")
        try:
            ok = COMMANDS[name]() and ok
        except ScanError as exc:
            print(f"ERROR: {exc}")
            ok = False
            break
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
