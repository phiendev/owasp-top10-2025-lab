"""A04 Cryptographic Failures and A07 Authentication Failures.

Registration stores unsalted MD5 password hashes and login has no lockout in
vulnerable mode; secure mode uses PBKDF2 hashes, secure cookie flags and a
per-username lockout after repeated failed logins.
"""

import sqlite3
import time

from flask import Blueprint, jsonify, request, session

from config import MODE
from db import db
from security import HASH_ALGORITHM, audit, hash_password, verify_password

LOCKOUT_THRESHOLD = 5
LOCKOUT_WINDOW_SECONDS = 900

bp = Blueprint("auth", __name__)


@bp.post("/register")
def register():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    email = str(data.get("email", ""))
    if not username or not password:
        return jsonify(error="username and password required"), 400
    password_hash = hash_password(password)
    conn = db()
    try:
        conn.execute(
            "INSERT INTO users (username, email, role, password_hash, api_key)"
            " VALUES (?, ?, ?, ?, ?)",
            (username, email, "user", password_hash, f"{username}-demo-key"),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify(error="user exists"), 409
    conn.close()
    audit("user_registered", username=username)
    if MODE == "secure":
        # Never return password hashes to clients.
        return jsonify(username=username, hash_algorithm=HASH_ALGORITHM)
    return jsonify(username=username, password_hash=password_hash, hash_algorithm=HASH_ALGORITHM)


@bp.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", ""))
    password = str(data.get("password", ""))
    conn = db()
    if MODE == "secure":
        cutoff = time.time() - LOCKOUT_WINDOW_SECONDS
        attempts = conn.execute(
            "SELECT COUNT(*) FROM login_attempts WHERE username = ? AND attempted_at >= ?",
            (username, cutoff),
        ).fetchone()[0]
        if attempts >= LOCKOUT_THRESHOLD:
            conn.close()
            audit("login_blocked", username=username)
            return jsonify(error="too many failed attempts, try again later"), 429
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if row is None or not verify_password(row["password_hash"], password):
        if MODE == "secure":
            conn.execute(
                "INSERT INTO login_attempts (username, attempted_at) VALUES (?, ?)",
                (username, time.time()),
            )
            conn.commit()
        conn.close()
        audit("login_failed", username=username)
        return jsonify(error="invalid credentials"), 401
    if MODE == "secure":
        conn.execute("DELETE FROM login_attempts WHERE username = ?", (username,))
        conn.commit()
    conn.close()
    session["user"] = username
    session["role"] = row["role"]
    audit("login_success", username=username, role=row["role"])
    return jsonify(user=username, role=row["role"])
