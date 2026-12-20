"""A01 Broken Access Control: IDOR and SSRF (2025 folds SSRF into A01)."""

from urllib.parse import urlsplit

import requests
from flask import Blueprint, Response, jsonify, request, session

from config import FETCH_ALLOWLIST, MODE
from db import db
from security import audit

bp = Blueprint("access", __name__)


def _allowed_target(url: str) -> bool:
    try:
        parts = urlsplit(url)
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return False
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return False
    return f"{parts.hostname.lower()}:{port}" in FETCH_ALLOWLIST


# IDOR: any caller can read any user record, no ownership check.
@bp.get("/api/users/<int:user_id>")
def api_user(user_id: int):
    if MODE == "secure":
        actor = session.get("user")
        if not actor:
            audit("user_viewed", user_id=user_id, actor=None, allowed=False, reason="unauthenticated")
            return jsonify(error="authentication required"), 401
        conn = db()
        row = conn.execute(
            "SELECT id, username, email, role, api_key FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        conn.close()
        if row is None:
            return jsonify(error="not found"), 404
        if session.get("role") != "admin" and row["username"] != actor:
            audit("user_viewed", user_id=user_id, actor=actor, allowed=False, reason="not owner")
            return jsonify(error="forbidden"), 403
        audit("user_viewed", user_id=user_id, actor=actor, allowed=True)
        return jsonify(dict(row))

    conn = db()
    row = conn.execute(
        "SELECT id, username, email, role, api_key FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    conn.close()
    if row is None:
        return jsonify(error="not found"), 404
    audit("user_viewed", user_id=user_id)
    return jsonify(dict(row))


# SSRF: the server fetches any URL the caller supplies, no allowlist.
@bp.get("/fetch")
def fetch_url():
    url = request.args.get("url", "")
    if not url:
        return jsonify(error="url required"), 400
    if MODE == "secure" and not _allowed_target(url):
        audit("ssrf_blocked", url=url, reason="target not in allowlist")
        return jsonify(error="url not allowed"), 403
    try:
        resp = requests.get(url, timeout=3, allow_redirects=(MODE != "secure"))
    except requests.RequestException as exc:
        return jsonify(error=str(exc)), 502
    audit("url_fetched", url=url)
    return Response(
        resp.text,
        status=resp.status_code,
        mimetype=resp.headers.get("Content-Type", "text/plain"),
    )
