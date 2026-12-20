"""Configuration read from the environment when the container starts."""

from __future__ import annotations

import os
from pathlib import Path

MODE = os.environ.get("APP_MODE", "vulnerable").lower()
SECRET_KEY = os.environ.get("APP_SECRET_KEY", "local-demo-secret-key")
ADMIN_USER = os.environ.get("APP_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("APP_ADMIN_PASSWORD", "local-demo-admin")
DEMO_USER = os.environ.get("APP_USER_USER", "demo")
DEMO_PASSWORD = os.environ.get("APP_USER_PASSWORD", "local-demo-user")
DB_PATH = Path(os.environ.get("APP_DB_PATH", "/data/app.db"))
AUDIT_PATH = Path(os.environ.get("APP_AUDIT_PATH", "/runtime/audit/app.jsonl"))
# Secure mode SSRF fix: /fetch may only reach these host:port entries.
FETCH_ALLOWLIST = {
    item.strip().lower()
    for item in os.environ.get("APP_FETCH_ALLOWLIST", "app:8000").split(",")
    if item.strip()
}
