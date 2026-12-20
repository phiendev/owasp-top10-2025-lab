"""A04 Cryptographic Failures and A07 Authentication Failures.

Registration stores unsalted MD5 password hashes (A04); login has no lockout
or rate limit, and the session cookie lacks security flags in vulnerable
mode (A07).
"""

import sqlite3

from flask import Blueprint, jsonify, request, session

from db import db
from security import audit, md5

bp = Blueprint("auth", __name__)


@bp.post("/register")
def register():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    email = str(data.get("email", ""))
    if not username or not password:
        return jsonify(error="username and password required"), 400
    password_hash = md5(password)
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
    return jsonify(username=username, password_hash=password_hash, hash_algorithm="md5")


@bp.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", ""))
    password = str(data.get("password", ""))
    conn = db()
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    if row is None or row["password_hash"] != md5(password):
        audit("login_failed", username=username)
        return jsonify(error="invalid credentials"), 401
    session["user"] = username
    session["role"] = row["role"]
    audit("login_success", username=username, role=row["role"])
    return jsonify(user=username, role=row["role"])
