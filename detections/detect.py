#!/usr/bin/env python3
"""Detection rules for the OWASP Top 10:2025 lab.

Reads three JSON Lines log sources:
  runtime/waf/access.jsonl      nginx JSON access log from the ModSecurity WAF
  runtime/waf/modsecurity.json  ModSecurity CRS JSON audit log (blocked requests)
  runtime/audit/app.jsonl       app JSON audit log (written by APP_MODE=secure)

Benign traffic must produce zero alerts; attack traffic raises one alert per
matched rule. Use --expect clean|alerts for automated false-positive checks.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent.parent
SQLI_RE = re.compile(
    r"(?i)(?:'\s*or\s+\d+\s*=\s*\d+|\bunion\s+select\b|\bsleep\s*\(|\bbenchmark\s*\(|;\s*drop\s+table\b|--\s*$|/\*)"
)
INTERNAL_HOSTS = {"internal", "localhost", "metadata.google.internal"}
BURST_WINDOW_SECONDS = 60
BURST_THRESHOLD = 5


@dataclass
class Alert:
    ts: str
    category: str
    rule: str
    severity: str
    source: str
    detail: str


def parse_ts(value: str) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def is_internal_url(url: str) -> bool:
    """True for loopback/private/link-local IPs and internal-only hostnames."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    if parts.scheme and parts.scheme not in ("http", "https"):
        return True
    host = (parts.hostname or "").lower()
    if not host:
        return False
    if host in INTERNAL_HOSTS or host.endswith(".internal") or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified


def body_username(body: str) -> str:
    if not body:
        return ""
    try:
        data = json.loads(body)
        if isinstance(data, dict):
            return str(data.get("username", ""))
    except json.JSONDecodeError:
        pass
    match = re.search(r'"username"\s*:\s*"([^"]+)"', body)
    return match.group(1) if match else ""


def divide_query_invalid(query: dict[str, list[str]]) -> bool:
    try:
        int((query.get("a") or ["0"])[0])
        b = int((query.get("b") or ["0"])[0])
    except ValueError:
        return True
    return b == 0


def burst_alerts(alerts, failures, rule, category, source, detail_fn):
    """Emit one alert whenever a key collects >= threshold events in the window."""
    for key, items in failures.items():
        items.sort(key=lambda pair: pair[0])
        window: deque[datetime] = deque()
        for dt, ts in items:
            window.append(dt)
            while window and (dt - window[0]).total_seconds() > BURST_WINDOW_SECONDS:
                window.popleft()
            if len(window) >= BURST_THRESHOLD:
                alerts.append(Alert(ts, category, rule, "high", source, detail_fn(key, len(window))))
                window.clear()


def waf_access_alerts(events: list[dict]) -> list[Alert]:
    alerts: list[Alert] = []
    failures: dict[tuple[str, str], list[tuple[datetime, str]]] = defaultdict(list)
    for ev in events:
        ts = str(ev.get("ts", ""))
        src = str(ev.get("src", "?"))
        method = str(ev.get("method", "")).upper()
        uri = str(ev.get("uri", "/"))
        parts = urlsplit(uri)
        path = parts.path
        query = parse_qs(parts.query, keep_blank_values=True)
        status = int(ev.get("status") or 0)
        cookie = str(ev.get("cookie", ""))
        auth_token = str(ev.get("auth_token", ""))
        body = str(ev.get("body", ""))

        if method == "GET" and re.fullmatch(r"/api/users/\d+", path) and "session=" not in cookie:
            alerts.append(Alert(ts, "A01", "waf-idor-unauth-user-read", "high", "waf-access",
                                f"{src} requested {path} without a session cookie (status {status})"))
        if path == "/fetch":
            url = (query.get("url") or [""])[0]
            if is_internal_url(url):
                alerts.append(Alert(ts, "A01", "waf-ssrf-internal-url", "high", "waf-access",
                                    f"{src} asked /fetch to reach internal target {url} (status {status})"))
        if path == "/debug/config":
            alerts.append(Alert(ts, "A02", "waf-debug-config-access", "medium", "waf-access",
                                f"{src} accessed {path} (status {status})"))
        if path in ("/reset/request", "/reset/confirm") and body_username(body) == "admin":
            alerts.append(Alert(ts, "A06", "waf-admin-password-reset", "high", "waf-access",
                                f"{src} called {path} for admin (status {status})"))
        if method == "GET" and path == "/admin" and auth_token:
            alerts.append(Alert(ts, "A08", "waf-admin-token-use", "high", "waf-access",
                                f"{src} called /admin with X-Auth-Token {auth_token[:10]}... (status {status})"))
        if path == "/divide" and (status >= 500 or divide_query_invalid(query)):
            alerts.append(Alert(ts, "A10", "waf-divide-error-probe", "medium", "waf-access",
                                f"{src} probed {uri} -> status {status}"))
        if method == "POST" and path == "/login" and status == 401:
            dt = parse_ts(ts)
            if dt:
                failures[(src, body_username(body))].append((dt, ts))

    burst_alerts(alerts, failures, "waf-brute-force-login", "A07", "waf-access",
                 lambda key, count: f"{key[0]} failed {count} logins for user '{key[1]}' within {BURST_WINDOW_SECONDS}s")
    return alerts


def modsecurity_alerts(events: list[dict]) -> list[Alert]:
    alerts: list[Alert] = []
    for ev in events:
        tx = ev.get("transaction", ev)
        req = tx.get("request") or {}
        resp = tx.get("response") or {}
        uri = req.get("uri", "")
        method = req.get("method", "")
        src = tx.get("client_ip", "")
        status = resp.get("http_code", "")
        ts = tx.get("time_stamp", "")
        messages = tx.get("messages") or []

        def first_match(kind: str):
            for msg in messages:
                text = (msg.get("message") or "").lower()
                details = msg.get("details") or {}
                tags = [str(tag).lower() for tag in (details.get("tags") or [])]
                if kind == "sqli" and ("attack-sqli" in tags or "sql injection" in text):
                    return msg
                if kind == "xss" and ("attack-xss" in tags or "xss" in text or "cross-site scripting" in text):
                    return msg
            return None

        for kind, rule, label in (
            ("sqli", "waf-crs-sqli", "SQL injection"),
            ("xss", "waf-crs-xss", "XSS"),
        ):
            msg = first_match(kind)
            if msg:
                details = msg.get("details") or {}
                rule_id = details.get("ruleId", "?")
                alerts.append(Alert(
                    ts, "A05", rule, "high", "modsecurity",
                    f"CRS blocked {label} from {src}: {method} {uri} -> HTTP {status} "
                    f"(rule {rule_id}: {msg.get('message')})",
                ))
    return alerts


def app_audit_alerts(events: list[dict]) -> list[Alert]:
    alerts: list[Alert] = []
    failures: dict[tuple[str, str], list[tuple[datetime, str]]] = defaultdict(list)
    for ev in events:
        ts = str(ev.get("ts", ""))
        event = str(ev.get("event", ""))
        src = str(ev.get("src", "?"))
        if event in ("debug_config_viewed", "debug_config_blocked"):
            alerts.append(Alert(ts, "A02", "app-debug-config-access", "medium", "app-audit",
                                f"{src} touched debug endpoint {ev.get('path', '/debug/config')}"))
        elif event in ("url_fetched", "ssrf_blocked") and is_internal_url(str(ev.get("url", ""))):
            alerts.append(Alert(ts, "A01", "app-ssrf-internal-url", "high", "app-audit",
                                f"{src} attempted internal URL {ev.get('url')} (event {event})"))
        elif event == "user_viewed" and ev.get("allowed") is False:
            alerts.append(Alert(ts, "A01", "app-idor-denied-user-read", "high", "app-audit",
                                f"{src} tried to read user {ev.get('user_id')} as {ev.get('actor') or 'anonymous'}"))
        elif event == "search" and SQLI_RE.search(str(ev.get("query", ""))):
            alerts.append(Alert(ts, "A05", "app-sqli-pattern-in-search", "high", "app-audit",
                                f"{src} sent SQLi-like search query {ev.get('query')!r}"))
        elif event in ("reset_requested", "password_reset") and ev.get("username") == "admin":
            alerts.append(Alert(ts, "A06", "app-admin-password-reset", "high", "app-audit",
                                f"{src} triggered {event} for admin"))
        elif event in ("admin_access", "admin_access_denied"):
            alerts.append(Alert(ts, "A08", "app-admin-token-activity", "high", "app-audit",
                                f"{src} {event} user={ev.get('user', ev.get('reason', 'unknown'))}"))
        elif event == "unhandled_error" or (event == "invalid_input" and ev.get("path") == "/divide"):
            alerts.append(Alert(ts, "A10", "app-error-handling-probe", "medium", "app-audit",
                                f"{src} triggered {event} on {ev.get('path', '?')} ({ev.get('reason', 'no detail')})"))
        elif event in ("login_failed", "login_blocked"):
            dt = parse_ts(ts)
            if dt:
                failures[(src, str(ev.get("username", "")))].append((dt, ts))

    burst_alerts(alerts, failures, "app-brute-force-login", "A07", "app-audit",
                 lambda key, count: f"{key[0]} failed {count} logins for user '{key[1]}' within {BURST_WINDOW_SECONDS}s")
    return alerts


def load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    events: list[dict] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            events.append(item)
    return events


def main() -> int:
    parser = argparse.ArgumentParser(description="Run detection rules over lab logs.")
    parser.add_argument("--waf-access", type=Path, default=ROOT / "runtime/waf/access.jsonl")
    parser.add_argument("--waf-modsec", type=Path, default=ROOT / "runtime/waf/modsecurity.json")
    parser.add_argument("--app-audit", type=Path, default=ROOT / "runtime/audit/app.jsonl")
    parser.add_argument("--out", type=Path, default=ROOT / "runtime/reports/alerts.json")
    parser.add_argument("--expect", choices=("any", "alerts", "clean"), default="any")
    args = parser.parse_args()

    access_events = load_jsonl(args.waf_access)
    modsec_events = load_jsonl(args.waf_modsec)
    audit_events = load_jsonl(args.app_audit)

    alerts = (
        waf_access_alerts(access_events)
        + modsecurity_alerts(modsec_events)
        + app_audit_alerts(audit_events)
    )
    alerts.sort(key=lambda alert: (alert.category, alert.source, alert.rule, alert.ts))

    print("Detection run over lab logs")
    print(f"  waf access events:    {len(access_events)} ({args.waf_access})")
    print(f"  modsecurity events:   {len(modsec_events)} ({args.waf_modsec})")
    print(f"  app audit events:     {len(audit_events)} ({args.app_audit})")
    print()
    for alert in alerts:
        print(f"[{alert.severity.upper():6}] {alert.category} {alert.rule} ({alert.source}): {alert.detail}")

    by_category: dict[str, int] = defaultdict(int)
    for alert in alerts:
        by_category[alert.category] += 1
    breakdown = ", ".join(f"{cat}={count}" for cat, count in sorted(by_category.items())) or "none"
    print(f"\nAlerts: {len(alerts)} ({breakdown})")

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "inputs": {
            "waf_access_events": len(access_events),
            "modsecurity_events": len(modsec_events),
            "app_audit_events": len(audit_events),
        },
        "alert_count": len(alerts),
        "alerts_by_category": dict(sorted(by_category.items())),
        "alerts": [asdict(alert) for alert in alerts],
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.expect == "clean":
        ok = not alerts
    elif args.expect == "alerts":
        ok = bool(alerts)
    else:
        ok = True
    print(f"RESULT: {'PASS' if ok else 'FAIL'} (expected {args.expect}); report: {args.out}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
