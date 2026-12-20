"""A10 Mishandling of Exceptional Conditions: unhandled errors leak tracebacks."""

from flask import Blueprint, jsonify, request

from config import MODE
from security import audit

bp = Blueprint("errors", __name__)


@bp.get("/divide")
def divide():
    try:
        a = int(request.args.get("a", "0"))
        b = int(request.args.get("b", "0"))
    except ValueError:
        if MODE == "secure":
            audit("invalid_input", path="/divide", reason="non-integer input")
            return jsonify(error="a and b must be integers"), 400
        raise
    if b == 0 and MODE == "secure":
        audit("invalid_input", path="/divide", reason="division by zero")
        return jsonify(error="b must not be zero"), 400
    return jsonify(result=a / b)
