"""Password hashing, signed tokens and the audit log.

A04: md5() is an unsalted MD5 hash in vulnerable mode; secure mode uses
PBKDF2-HMAC-SHA256 via Werkzeug.
A08: verify_token() skips the signature check in vulnerable mode; secure mode
requires a matching HMAC-SHA256 signature.
A09: audit() records nothing in vulnerable mode; secure mode appends JSON lines.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
from datetime import datetime, timezone

from flask import request
from werkzeug.security import check_password_hash, generate_password_hash

from config import AUDIT_PATH, MODE, SECRET_KEY

HASH_ALGORITHM = "pbkdf2-sha256" if MODE == "secure" else "md5"
PBKDF2_ITERATIONS = 600_000
_AUDIT_LOCK = threading.Lock()


def md5(password: str) -> str:
    """Vulnerable password storage: unsalted MD5 (A04)."""
    return hashlib.md5(password.encode()).hexdigest()


def hash_password(password: str) -> str:
    if MODE == "secure":
        return generate_password_hash(password, method=f"pbkdf2:sha256:{PBKDF2_ITERATIONS}")
    return md5(password)


def verify_password(stored_hash: str, password: str) -> bool:
    if MODE == "secure":
        if not stored_hash.startswith(("pbkdf2:", "scrypt:")):
            return False
        try:
            return check_password_hash(stored_hash, password)
        except ValueError:
            return False
    return hmac.compare_digest(stored_hash, md5(password))


def audit(event: str, **fields) -> None:
    """A09: the vulnerable mode does not record security events."""
    if MODE != "secure":
        return
    AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "src": request.remote_addr,
        "path": request.path,
    }
    record.update(fields)
    with _AUDIT_LOCK:
        with AUDIT_PATH.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")


def b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def b64decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign(payload_b64: str) -> str:
    return hmac.new(SECRET_KEY.encode(), payload_b64.encode(), hashlib.sha256).hexdigest()


def issue_token(username: str, role: str) -> str:
    payload = b64encode(json.dumps({"user": username, "role": role}, separators=(",", ":")).encode())
    return f"{payload}.{sign(payload)}"


def verify_token(token: str) -> dict:
    payload_b64, _, signature = token.partition(".")
    if MODE == "secure" and not hmac.compare_digest(signature, sign(payload_b64)):
        raise ValueError("invalid signature")
    payload = json.loads(b64decode(payload_b64))
    if not isinstance(payload, dict):
        raise ValueError("invalid payload")
    return payload
