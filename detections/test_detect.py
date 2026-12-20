#!/usr/bin/env python3
"""Runnable self-check for the detection rules (assert-based, no framework)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from detect import app_audit_alerts, modsecurity_alerts, waf_access_alerts  # noqa: E402

T = "2026-12-21T00:00:{:02d}+00:00"


def waf(method, uri, status=200, **extra):
    event = {"ts": T.format(extra.pop("sec", 0)), "src": "172.32.0.20", "method": method, "uri": uri,
             "status": status, "cookie": "", "auth_token": "", "body": ""}
    event.update(extra)
    return event


def rules(alerts):
    return {(a.category, a.rule) for a in alerts}


def test_benign_waf_access_has_zero_alerts():
    events = [
        waf("POST", "/login", 200, body='{"username":"demo","password":"x"}'),
        waf("GET", "/api/users/2", cookie="session=abc"),
        waf("GET", "/fetch?url=http%3A%2F%2Fapp%3A8000%2Fhealthz"),
        waf("POST", "/reset/request", body='{"username":"demo"}'),
        waf("GET", "/divide?a=10&b=2"),
        waf("GET", "/search?q=welcome"),
    ]
    assert waf_access_alerts(events) == []


def test_attack_waf_access_rules():
    events = [
        waf("GET", "/api/users/1"),
        waf("GET", "/fetch?url=http%3A%2F%2Finternal%3A8080%2Fsecret.txt"),
        waf("GET", "/debug/config"),
        waf("POST", "/reset/request", body='{"username":"admin"}'),
        waf("GET", "/admin", auth_token="eyJ0eXAiOiJKV1QifQ.sig"),
        waf("GET", "/divide?a=1&b=0", 500),
    ]
    got = rules(waf_access_alerts(events))
    expected = {
        ("A01", "waf-idor-unauth-user-read"),
        ("A01", "waf-ssrf-internal-url"),
        ("A02", "waf-debug-config-access"),
        ("A06", "waf-admin-password-reset"),
        ("A08", "waf-admin-token-use"),
        ("A10", "waf-divide-error-probe"),
    }
    assert expected <= got, expected - got


def test_brute_force_burst():
    body = '{"username":"a07-probe","password":"wrong"}'
    failures = [waf("POST", "/login", 401, sec=i, body=body) for i in range(8)]
    alerts = waf_access_alerts(failures)
    assert len(alerts) == 1 and alerts[0].rule == "waf-brute-force-login"
    four = [waf("POST", "/login", 401, sec=i, body=body) for i in range(4)]
    assert waf_access_alerts(four) == []
    # Failures spread across different usernames must not be merged into one burst.
    mixed = [waf("POST", "/login", 401, sec=i, body=f'{{"username":"u{i}"}}') for i in range(6)]
    assert waf_access_alerts(mixed) == []


def test_modsecurity_rules():
    def tx(messages):
        return {"transaction": {"client_ip": "172.32.0.20", "time_stamp": "t",
                                "request": {"method": "GET", "uri": "/search?q=x"},
                                "response": {"http_code": 403}, "messages": messages}}

    events = [
        tx([{"message": "SQL Injection Attack Detected via libinjection",
             "details": {"ruleId": "942100", "tags": ["attack-sqli"]}},
            {"message": "Inbound Anomaly Score Exceeded",
             "details": {"ruleId": "949110", "tags": ["anomaly-evaluation"]}}]),
        tx([{"message": "XSS Attack Detected via libinjection",
             "details": {"ruleId": "941100", "tags": ["attack-xss"]}}]),
    ]
    got = rules(modsecurity_alerts(events))
    assert ("A05", "waf-crs-sqli") in got and ("A05", "waf-crs-xss") in got


def test_app_audit_benign_and_attack():
    benign = [
        {"ts": T.format(0), "src": "172.32.0.20", "event": "login_success", "username": "demo"},
        {"ts": T.format(1), "src": "172.32.0.20", "event": "search", "query": "welcome"},
        {"ts": T.format(2), "src": "172.32.0.20", "event": "user_viewed", "user_id": 2,
         "actor": "demo", "allowed": True},
        {"ts": T.format(3), "src": "172.32.0.20", "event": "reset_requested", "username": "demo"},
        {"ts": T.format(4), "src": "172.32.0.20", "event": "url_fetched", "url": "http://app:8000/healthz"},
    ]
    assert app_audit_alerts(benign) == []

    attacks = [
        {"ts": T.format(0), "src": "1", "event": "url_fetched", "url": "http://internal:8080/secret.txt"},
        {"ts": T.format(1), "src": "1", "event": "user_viewed", "user_id": 1, "actor": "demo", "allowed": False},
        {"ts": T.format(2), "src": "1", "event": "search", "query": "' OR 1=1--"},
        {"ts": T.format(3), "src": "1", "event": "password_reset", "username": "admin"},
        {"ts": T.format(4), "src": "1", "event": "admin_access_denied", "reason": "invalid token"},
        {"ts": T.format(5), "src": "1", "event": "unhandled_error", "path": "/divide"},
        {"ts": T.format(6), "src": "1", "event": "invalid_input", "path": "/divide",
         "reason": "division by zero"},
    ]
    got = rules(app_audit_alerts(attacks))
    expected = {
        ("A01", "app-ssrf-internal-url"),
        ("A01", "app-idor-denied-user-read"),
        ("A05", "app-sqli-pattern-in-search"),
        ("A06", "app-admin-password-reset"),
        ("A08", "app-admin-token-activity"),
        ("A10", "app-error-handling-probe"),
    }
    assert expected <= got, expected - got


def test_app_audit_brute_force():
    failures = [
        {"ts": T.format(i), "src": "172.32.0.20", "event": "login_failed", "username": "a07-probe"}
        for i in range(5)
    ]
    alerts = app_audit_alerts(failures)
    assert len(alerts) == 1 and alerts[0].rule == "app-brute-force-login"


if __name__ == "__main__":
    tests = [fn for name, fn in sorted(globals().items()) if name.startswith("test_") and callable(fn)]
    for fn in tests:
        fn()
        print(f"ok  {fn.__name__}")
    print(f"DETECTION TESTS PASS: {len(tests)}/{len(tests)}")
