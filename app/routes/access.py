"""A01 Broken Access Control: IDOR and SSRF (2025 folds SSRF into A01)."""

import requests
from flask import Blueprint, Response, jsonify, request

from db import db
from security import audit

bp = Blueprint("access", __name__)


# IDOR: any caller can read any user record, no ownership check.
@bp.get("/api/users/<int:user_id>")
def api_user(user_id: int):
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
    try:
        resp = requests.get(url, timeout=3)
    except requests.RequestException as exc:
        return jsonify(error=str(exc)), 502
    audit("url_fetched", url=url)
    return Response(
        resp.text,
        status=resp.status_code,
        mimetype=resp.headers.get("Content-Type", "text/plain"),
    )
