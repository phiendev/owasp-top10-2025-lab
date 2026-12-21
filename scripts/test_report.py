#!/usr/bin/env python3
"""Runnable self-check for the verification report builder (assert-based)."""

import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from report import (  # noqa: E402
    CATEGORIES,
    build_report,
    render_markdown,
    validate_artifacts,
)


def make_artifacts():
    def exploit(exploited):
        return {
            "ok": True,
            "summary": "summary",
            "categories": [
                {
                    "code": code,
                    "title": title,
                    "exploited": exploited,
                    "checks": [{"name": "probe", "exploited": exploited, "detail": "x"}],
                }
                for code, title, _ in CATEGORIES
            ],
        }

    def alerts(count, alerts_list=None, audit_events=0):
        alerts_list = alerts_list or []
        return {
            "alert_count": count,
            "alerts": alerts_list,
            "alerts_by_category": {},
            "inputs": {"app_audit_events": audit_events},
        }

    attack_alerts = [
        {"category": "A01", "source": "waf-access"},
        {"category": "A01", "source": "app-audit"},
    ]
    steps = [
        {"name": "vulnerable.smoke", "detail": "SMOKE PASS: 17/17 checks"},
        {"name": "secure.smoke", "detail": "SMOKE PASS: 17/17 checks"},
        {"name": "vulnerable.benign", "detail": "BENIGN PASS: 12/12 flows"},
        {"name": "secure.benign", "detail": "BENIGN PASS: 12/12 flows"},
    ]
    zap_vuln = {"site": [{"alerts": [
        {"pluginid": pid, "alert": name, "riskdesc": "Low", "riskcode": "1", "count": "1"}
        for pid, name in (("10021", "x"), ("10038", "x"), ("10063", "x"))
    ]}]}
    zap_secure = {"site": [{"alerts": [
        {"pluginid": "10036", "alert": "Server", "riskdesc": "Low", "riskcode": "1", "count": "1"}
    ]}]}
    return {
        "exploit_vulnerable": exploit(True),
        "exploit_secure": exploit(False),
        "alerts_benign_vulnerable": alerts(0),
        "alerts_attack_vulnerable": alerts(1, [{"category": "A01", "source": "waf-access"}]),
        "alerts_benign_secure": alerts(0),
        "alerts_attack_secure": alerts(2, attack_alerts, audit_events=4),
        "run": {"steps": steps},
        "semgrep": {"results": [{
            "check_id": "security.semgrep.owasp-a04-weak-md5-password-hash",
            "path": "app/security.py",
            "start": {"line": 31},
            "extra": {"metadata": {"category": "A04:2025"}},
        }]},
        "trivy_vulnerable": {"Results": [{"Type": "pip", "Vulnerabilities": [{
            "VulnerabilityID": "CVE-X", "PkgName": "requests",
            "InstalledVersion": "2.25.1", "FixedVersion": "2.31.0", "Severity": "MEDIUM",
        }]}]},
        "trivy_secure": {"Results": [{"Type": "pip", "Vulnerabilities": []}]},
        "gitleaks": [],
        "zap_vulnerable": zap_vuln,
        "zap_secure": zap_secure,
    }


def test_build_report_covers_all_categories_and_gates():
    report = build_report(make_artifacts())
    assert len(report["categories"]) == 10
    for row in report["categories"]:
        assert row["vulnerable_exploit"].startswith("EXPLOITED")
        assert row["secure_verification"].startswith("BLOCKED")
    rows = {row["code"]: row for row in report["categories"]}
    assert "2 alert(s)" in rows["A01"]["detection"]
    assert "1 CVE(s)" in rows["A03"]["detection"]
    assert "weak-md5-password-hash (found)" in rows["A04"]["detection"]
    assert "secure audit events: 4" in rows["A09"]["detection"]
    gates = {row["gate"]: row for row in report["gates"]}
    assert gates["Exploit suite"]["vulnerable"] == "summary"
    assert "3/3 missing-header alerts" in gates["ZAP baseline"]["vulnerable"]
    markdown = render_markdown(report)
    assert "| A10 Mishandling of Exceptional Conditions |" in markdown
    assert "## OWASP Top 10:2025 matrix" in markdown


def test_validate_artifacts_rejects_inconsistent_runs():
    artifacts = make_artifacts()
    assert validate_artifacts(artifacts) == []

    bad = copy.deepcopy(artifacts)
    bad["exploit_vulnerable"]["categories"][0]["exploited"] = False
    assert any("not exploited in vulnerable mode" in p for p in validate_artifacts(bad))

    bad = copy.deepcopy(artifacts)
    bad["exploit_secure"]["categories"][0]["exploited"] = True
    assert any("still exploited in secure mode" in p for p in validate_artifacts(bad))

    bad = copy.deepcopy(artifacts)
    bad["alerts_benign_secure"]["alert_count"] = 1
    assert any("expected 0 alerts" in p for p in validate_artifacts(bad))

    bad = copy.deepcopy(artifacts)
    bad["alerts_attack_secure"]["alert_count"] = 0
    assert any("expected attack alerts" in p for p in validate_artifacts(bad))


if __name__ == "__main__":
    tests = [fn for name, fn in sorted(globals().items()) if name.startswith("test_") and callable(fn)]
    for fn in tests:
        fn()
        print(f"ok  {fn.__name__}")
    print(f"REPORT TESTS PASS: {len(tests)}/{len(tests)}")
