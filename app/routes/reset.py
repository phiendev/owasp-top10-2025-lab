"""A06 Insecure Design: password reset tokens.

Vulnerable mode returns a predictable token derived from the username and
lets the caller use it directly. Secure mode generates a random token, stores
only its hash, expires it, deletes it after use and never returns it in HTTP.
"""

import hashlib
import secrets
import time

from flask import Blueprint, jsonify, request

from config import MODE
from db import db
from security import audit, hash_password, md5

RESET_TOKEN_TTL_SECONDS = 900

bp = Blueprint("reset", __name__)


@bp.post("/reset/request")
def reset_request():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", ""))
    conn = db()
    row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if row is None:
        conn.close()
        if MODE == "secure":
            # Same response for known and unknown users: no account enumeration.
            return jsonify(message="if the account exists, a reset link has been sent")
        return jsonify(error="unknown user"), 404
    if MODE == "secure":
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        conn.execute("DELETE FROM reset_tokens WHERE username = ?", (username,))
        conn.execute(
            "INSERT INTO reset_tokens (username, token, expires) VALUES (?, ?, ?)",
            (username, token_hash, time.time() + RESET_TOKEN_TTL_SECONDS),
        )
        conn.commit()
        conn.close()
        audit("reset_requested", username=username)
        # The token would be emailed in production; it is never sent over HTTP.
        return jsonify(message="if the account exists, a reset link has been sent")
    # Predictable token derived from the username, and returned to the caller.
    token = md5(username)[:8]
    conn.execute(
        "INSERT INTO reset_tokens (username, token, expires) VALUES (?, ?, ?)",
        (username, token, time.time() + 3600),
    )
    conn.commit()
    conn.close()
    audit("reset_requested", username=username)
    return jsonify(username=username, token=token, expires_in=3600)


@bp.post("/reset/confirm")
def reset_confirm():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", ""))
    token = str(data.get("token", ""))
    new_password = str(data.get("new_password", ""))
    if MODE == "secure":
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        conn = db()
        row = conn.execute(
            "SELECT * FROM reset_tokens WHERE username = ? AND token = ?"
            " ORDER BY id DESC LIMIT 1",
            (username, token_hash),
        ).fetchone()
        if row is None or row["expires"] < time.time() or len(new_password) < 8:
            conn.close()
            audit("password_reset_failed", username=username)
            return jsonify(error="invalid token or password too short"), 400
        new_hash = hash_password(new_password)
        conn.execute("UPDATE users SET password_hash = ? WHERE username = ?", (new_hash, username))
        conn.execute("DELETE FROM reset_tokens WHERE username = ?", (username,))
        conn.commit()
        conn.close()
        audit("password_reset", username=username)
        return jsonify(ok=True)

    conn = db()
    row = conn.execute(
        "SELECT * FROM reset_tokens WHERE username = ? AND token = ?"
        " ORDER BY id DESC LIMIT 1",
        (username, token),
    ).fetchone()
    if row is None or row["expires"] < time.time():
        conn.close()
        return jsonify(error="invalid token"), 400
    conn.execute("UPDATE users SET password_hash = ? WHERE username = ?", (hash_password(new_password), username))
    conn.commit()
    conn.close()
    audit("password_reset", username=username)
    return jsonify(ok=True)
