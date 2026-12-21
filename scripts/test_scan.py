#!/usr/bin/env python3
"""Runnable self-check for the scan report validators (assert-based, no framework)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scan import (  # noqa: E402
    DAST_HEADER_RULES,
    EXPECTED_SAST_RULES,
    validate_dast,
    validate_sast,
    validate_sca,
    validate_secrets,
)


def semgrep_report(*rule_ids):
    return {
        "errors": [],
        "results": [
            {
                "check_id": f"security.semgrep.{rule_id}",
                "path": "app/example.py",
                "start": {"line": 1},
                "extra": {"metadata": {"category": "A01:2025"}},
            }
            for rule_id in rule_ids
        ],
    }


def test_sast_accepts_one_finding_per_expected_rule():
    assert validate_sast(semgrep_report(*sorted(EXPECTED_SAST_RULES))) == []


def test_sast_rejects_missing_extra_duplicate_and_errors():
    rules = sorted(EXPECTED_SAST_RULES)
    assert any("missing" in p for p in validate_sast(semgrep_report(*rules[:-1])))
    assert any("unexpected" in p for p in validate_sast(semgrep_report(*rules, "owasp-extra")))
    assert any("exactly once" in p for p in validate_sast(semgrep_report(*rules, rules[0])))
    report = semgrep_report(*rules)
    report["errors"] = [{"message": "parse error"}]
    assert any("error" in p for p in validate_sast(report))


def trivy_report(vulns):
    return {"Results": [{"Target": "requirements.txt", "Type": "pip", "Vulnerabilities": vulns}]}


def test_sca_requires_vulnerable_findings_and_clean_secure_requirements():
    vulns = [{
        "VulnerabilityID": "CVE-2023-32681",
        "PkgName": "requests",
        "InstalledVersion": "2.25.1",
        "FixedVersion": "2.31.0",
        "Severity": "MEDIUM",
    }]
    vulnerable = trivy_report(vulns)
    clean = trivy_report([])
    assert validate_sca(vulnerable, clean) == []
    assert validate_sca(clean, clean)
    assert validate_sca(vulnerable, vulnerable)
    assert validate_sca({"Results": []}, clean)


def test_secrets_rejects_any_leak():
    assert validate_secrets([]) == []
    assert validate_secrets([{"RuleID": "generic-api-key", "File": "x.py", "StartLine": 4}])


def zap_report(*plugin_ids, riskcode="1"):
    return {
        "site": [{
            "alerts": [
                {"pluginid": plugin_id, "alert": "x", "riskdesc": "Low", "riskcode": riskcode, "count": "1"}
                for plugin_id in plugin_ids
            ]
        }]
    }


def test_dast_checks_header_alerts_before_and_after_fix():
    headers = list(DAST_HEADER_RULES)
    assert validate_dast(zap_report(*headers, "10036"), "vulnerable") == []
    assert validate_dast(zap_report("10036"), "vulnerable")
    assert validate_dast(zap_report("10036"), "secure") == []
    assert validate_dast(zap_report(*headers, "10036"), "secure")
    assert validate_dast(zap_report("10036", riskcode="2"), "secure")


if __name__ == "__main__":
    tests = [fn for name, fn in sorted(globals().items()) if name.startswith("test_") and callable(fn)]
    for fn in tests:
        fn()
        print(f"ok  {fn.__name__}")
    print(f"SCAN TESTS PASS: {len(tests)}/{len(tests)}")
