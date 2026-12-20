"""A02 Security Misconfiguration: debug endpoint exposes secrets."""

from flask import Blueprint, jsonify

from config import ADMIN_PASSWORD, ADMIN_USER, DB_PATH, DEMO_PASSWORD, DEMO_USER, MODE, SECRET_KEY
from security import audit

bp = Blueprint("misconfig", __name__)


@bp.get("/debug/config")
def debug_config():
    audit("debug_config_viewed")
    return jsonify(
        mode=MODE,
        secret_key=SECRET_KEY,
        admin_user=ADMIN_USER,
        admin_password=ADMIN_PASSWORD,
        demo_user=DEMO_USER,
        demo_password=DEMO_PASSWORD,
        db_path=str(DB_PATH),
    )
