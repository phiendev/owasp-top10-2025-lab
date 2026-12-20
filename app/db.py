"""SQLite connection, schema and demo seed data."""

from __future__ import annotations

import sqlite3

from config import ADMIN_PASSWORD, ADMIN_USER, DB_PATH, DEMO_PASSWORD, DEMO_USER
from security import hash_password


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = db()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT,
            role TEXT NOT NULL DEFAULT 'user',
            password_hash TEXT NOT NULL,
            api_key TEXT
        );
        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            author TEXT,
            content TEXT
        );
        CREATE TABLE IF NOT EXISTS reset_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            token TEXT NOT NULL,
            expires REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            attempted_at REAL NOT NULL
        );
        """
    )
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        conn.executemany(
            "INSERT INTO users (username, email, role, password_hash, api_key)"
            " VALUES (?, ?, ?, ?, ?)",
            [
                (ADMIN_USER, "admin@lab.test", "admin", hash_password(ADMIN_PASSWORD), "admin-demo-key"),
                (DEMO_USER, "demo@lab.test", "user", hash_password(DEMO_PASSWORD), "demo-user-key"),
                ("alice", "alice@lab.test", "user", hash_password("local-demo-alice"), "alice-user-key"),
            ],
        )
        conn.executemany(
            "INSERT INTO comments (author, content) VALUES (?, ?)",
            [("demo", "welcome to the lab"), ("alice", "nice day for testing")],
        )
        conn.commit()
    conn.close()
