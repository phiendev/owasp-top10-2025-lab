"""A05 Injection: SQL injection in search, stored XSS in comments."""

import html
import sqlite3

from flask import Blueprint, jsonify, request, session

from config import MODE
from db import db
from security import audit

bp = Blueprint("injection", __name__)


# SQL injection: user input is formatted straight into the query in vulnerable
# mode; secure mode binds it as a query parameter.
@bp.get("/search")
def search():
    query_text = request.args.get("q", "")
    conn = db()
    if MODE == "secure":
        query = "SELECT id, author, content FROM comments WHERE content LIKE ?"
        params: tuple = (f"%{query_text}%",)
    else:
        query = f"SELECT id, author, content FROM comments WHERE content LIKE '%{query_text}%'"
        params = ()
    try:
        rows = [dict(row) for row in conn.execute(query, params).fetchall()]
    except sqlite3.Error as exc:
        conn.close()
        if MODE == "secure":
            audit("search_error")
            return jsonify(error="internal server error"), 500
        return jsonify(error=str(exc)), 500
    conn.close()
    audit("search", query=query_text)
    return jsonify(query=query_text, results=rows)


# Stored XSS: comment content is rendered without HTML escaping in vulnerable
# mode; secure mode escapes it.
@bp.get("/comments")
def comments():
    conn = db()
    rows = conn.execute("SELECT author, content FROM comments ORDER BY id").fetchall()
    conn.close()
    if MODE == "secure":
        body = "".join(
            f"<li><b>{html.escape(str(row['author']))}</b>: {html.escape(str(row['content']))}</li>"
            for row in rows
        )
    else:
        body = "".join(f"<li><b>{row['author']}</b>: {row['content']}</li>" for row in rows)
    return f"<h2>Comments</h2><ul>{body}</ul>"


@bp.post("/comments")
def add_comment():
    data = request.get_json(silent=True) or {}
    content = str(data.get("content", ""))
    author = str(data.get("author") or session.get("user", "guest"))
    if not content:
        return jsonify(error="content required"), 400
    conn = db()
    conn.execute("INSERT INTO comments (author, content) VALUES (?, ?)", (author, content))
    conn.commit()
    conn.close()
    audit("comment_added", author=author)
    return jsonify(ok=True)
