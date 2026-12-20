#!/usr/bin/env python3
"""Deliberately vulnerable Flask app for the OWASP Top 10:2025 lab.

APP_MODE=vulnerable (default) demonstrates the ten weaknesses; the secure
fixes are added in a later step. All data and credentials are lab demo values.

Modules:
  config.py      environment settings
  db.py          SQLite connection, schema and seed data
  security.py    password hashing, tokens and the audit log (A04/A08/A09)
  routes/        one module per feature, each labelled with its OWASP category
"""

from __future__ import annotations

import os
import traceback

from flask import Flask, Response, jsonify
from werkzeug.exceptions import HTTPException

from config import MODE, SECRET_KEY
from db import init_db
from routes import register_routes


def create_app() -> Flask:
    app = Flask(__name__)
    app.secret_key = SECRET_KEY
    app.config.update(
        SESSION_COOKIE_HTTPONLY=(MODE == "secure"),
        SESSION_COOKIE_SECURE=(MODE == "secure"),
        SESSION_COOKIE_SAMESITE=("Lax" if MODE == "secure" else None),
    )

    init_db()
    register_routes(app)

    # A10: Mishandling of Exceptional Conditions - traceback leak and fail-open errors.
    @app.errorhandler(Exception)
    def handle_exception(exc):
        if isinstance(exc, HTTPException):
            return exc
        if MODE == "vulnerable":
            return Response(traceback.format_exc(), status=500, mimetype="text/plain")
        app.logger.exception("unhandled error")
        return jsonify(error="internal server error"), 500

    return app


if __name__ == "__main__":
    create_app().run(
        host="0.0.0.0",
        port=int(os.environ.get("APP_PORT", "8000")),
        debug=False,
        threaded=True,
    )
