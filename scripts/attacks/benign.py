#!/usr/bin/env python3
"""Normal, non-malicious user traffic for the lab app.

False-positive baseline: every flow must keep working in vulnerable and
secure mode and must never raise a detection alert.
"""

from __future__ import annotations

import os
import sys
import time

from common import Client

USER = os.environ.get("APP_USER_USER", "demo")
PASSWORD = os.environ.get("APP_USER_PASSWORD", "local-demo-user")


def main() -> int:
    client = Client()
    checks: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append((name, ok, detail))

    r = client.get("/")
    check("index", r.status == 200 and "OWASP Top 10:2025" in r.body, f"GET / -> {r.status}")
    r = client.get("/healthz")
    check("healthz", r.status == 200 and r.body.strip().lower() == "ok", f"GET /healthz -> {r.status}")
    r = client.get("/version")
    check("version", r.status == 200 and r.json().get("mode") is not None, f"GET /version -> {r.status}")

    r = client.post("/login", {"username": USER, "password": PASSWORD})
    check("login", r.status == 200 and r.json().get("user") == USER, f"POST /login as {USER} -> {r.status}")

    r = client.get("/api/users/2")
    check(
        "own_profile",
        r.status == 200 and r.json().get("username") == USER,
        f"GET /api/users/2 with session -> {r.status}",
    )

    r = client.get("/search?q=welcome")
    results = r.json().get("results", [])
    check(
        "search",
        r.status == 200 and any("welcome" in row.get("content", "") for row in results),
        f"GET /search?q=welcome -> {r.status}, {len(results)} result(s)",
    )

    marker = f"benign note {int(time.time())}"
    r = client.post("/comments", {"content": marker})
    check("add_comment", r.status == 200, f"POST /comments -> {r.status}")
    r = client.get("/comments")
    check("list_comments", r.status == 200 and marker in r.body, f"GET /comments -> {r.status}")

    r = client.get("/fetch?url=http%3A%2F%2Fapp%3A8000%2Fhealthz")
    check("allowed_fetch", r.status == 200 and "ok" in r.body, f"GET /fetch?url=http://app:8000/healthz -> {r.status}")

    r = client.get("/divide?a=10&b=2")
    result = r.json().get("result")
    check("divide", r.status == 200 and result == 5.0, f"GET /divide?a=10&b=2 -> {r.status}, result={result}")

    r = client.post("/token", {"username": USER, "password": PASSWORD})
    check("api_token", r.status == 200 and bool(r.json().get("token")), f"POST /token -> {r.status}")

    r = client.post("/reset/request", {"username": USER})
    check("reset_request", r.status == 200, f"POST /reset/request -> {r.status}")

    print(f"Benign traffic -> {client.base_url}")
    failures = 0
    for name, ok, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")
        failures += 0 if ok else 1
    print()
    if failures:
        print(f"BENIGN FAIL: {failures}/{len(checks)} flows failed")
        return 1
    print(f"BENIGN PASS: {len(checks)}/{len(checks)} flows")
    return 0


if __name__ == "__main__":
    sys.exit(main())
