"""A08 Software or Data Integrity Failures: token signatures are not verified."""

import binascii
import json

from flask import Blueprint, jsonify, request

from db import db
from security import audit, issue_token, verify_password, verify_token

bp = Blueprint("integrity", __name__)


@bp.post("/token")
def token():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", ""))
    password = str(data.get("password", ""))
    conn = db()
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    if row is None or not verify_password(row["password_hash"], password):
        return jsonify(error="invalid credentials"), 401
    return jsonify(token=issue_token(username, row["role"]))


@bp.get("/admin")
def admin():
    token = request.headers.get("X-Auth-Token", "")
    try:
        payload = verify_token(token)
    except (ValueError, json.JSONDecodeError, binascii.Error):
        audit("admin_access_denied", reason="invalid token")
        return jsonify(error="invalid token"), 401
    if payload.get("role") != "admin":
        audit("admin_access_denied", reason="forbidden", user=payload.get("user"))
        return jsonify(error="forbidden"), 403
    audit("admin_access", user=payload.get("user"))
    return jsonify(admin_secret="local-demo-admin-secret", user=payload.get("user"))
