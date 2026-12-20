"""A06 Insecure Design: predictable password reset tokens."""

import hashlib
import time

from flask import Blueprint, jsonify, request

from db import db
from security import audit, md5

bp = Blueprint("reset", __name__)


@bp.post("/reset/request")
def reset_request():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", ""))
    conn = db()
    row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if row is None:
        conn.close()
        return jsonify(error="unknown user"), 404
    # Predictable token derived from the username, and returned to the caller.
    token = hashlib.md5(username.encode()).hexdigest()[:8]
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
    conn = db()
    row = conn.execute(
        "SELECT * FROM reset_tokens WHERE username = ? AND token = ?"
        " ORDER BY id DESC LIMIT 1",
        (username, token),
    ).fetchone()
    if row is None or row["expires"] < time.time():
        conn.close()
        return jsonify(error="invalid token"), 400
    conn.execute("UPDATE users SET password_hash = ? WHERE username = ?", (md5(new_password), username))
    conn.commit()
    conn.close()
    audit("password_reset", username=username)
    return jsonify(ok=True)
