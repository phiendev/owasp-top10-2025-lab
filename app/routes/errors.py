"""A10 Mishandling of Exceptional Conditions: unhandled errors leak tracebacks."""

from flask import Blueprint, jsonify, request

bp = Blueprint("errors", __name__)


@bp.get("/divide")
def divide():
    a = int(request.args.get("a", "0"))
    b = int(request.args.get("b", "0"))
    return jsonify(result=a / b)
