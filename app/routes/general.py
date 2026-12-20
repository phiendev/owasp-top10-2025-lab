"""Basic endpoints: index, health check and version."""

from importlib.metadata import version as pkg_version

from flask import Blueprint, jsonify

from config import MODE

bp = Blueprint("general", __name__)


@bp.get("/")
def index():
    return f"<h1>OWASP Top 10:2025 lab</h1><p>APP_MODE={MODE}</p>"


@bp.get("/healthz")
def healthz():
    return "ok\n"


@bp.get("/version")
def version():
    return jsonify(
        mode=MODE,
        flask=pkg_version("flask"),
        requests=pkg_version("requests"),
    )
