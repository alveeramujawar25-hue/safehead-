#!/usr/bin/env python3
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
from contextlib import contextmanager
from http import HTTPStatus
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
DB = Path(os.environ.get("SAFEHEAD_DB_PATH", ROOT / "safehead.db"))


@contextmanager
def db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    with db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            role TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            expires_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            hazard TEXT NOT NULL,
            severity TEXT NOT NULL,
            details TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS contacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            phone TEXT NOT NULL,
            relationship TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS sos_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            emergency_type TEXT NOT NULL,
            details TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        """)
        conn.execute("DELETE FROM sessions WHERE expires_at <= datetime('now')")


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200_000).hex()


class SafeHeadServer(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def send_json(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not length:
            return {}
        try:
            data = json.loads(self.rfile.read(length))
            return data if isinstance(data, dict) else None
        except json.JSONDecodeError:
            return None

    def bearer_user(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        token = auth[7:].strip()
        with db() as conn:
            row = conn.execute("""
                SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id
                WHERE s.token=? AND s.expires_at > datetime('now')
            """, (token,)).fetchone()
            return dict(row) if row else None

    def require_user(self):
        user = self.bearer_user()
        if not user:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Authentication required"})
            return None
        return user

    def do_POST(self):
        path = urlparse(self.path).path
        data = self.read_json()
        if data is None:
            return self.send_json(400, {"error": "Invalid JSON"})

        if path == "/api/auth/register":
            name = str(data.get("name", "")).strip()
            email = str(data.get("email", "")).strip().lower()
            password = str(data.get("password", ""))
            role = str(data.get("role", "Worker")).strip()
            if len(name) < 2 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or len(password) < 6:
                return self.send_json(400, {"error": "Name, valid email and 6-character password are required"})
            if role not in ("Worker", "Supervisor", "Rider"):
                role = "Worker"
            salt = secrets.token_hex(16)
            password_hash = hash_password(password, salt)
            try:
                with db() as conn:
                    cursor = conn.execute(
                        "INSERT INTO users(name,email,password_hash,salt,role,created_at) VALUES(?,?,?,?,?,datetime('now'))",
                        (name, email, password_hash, salt, role)
                    )
                    user_id = cursor.lastrowid
                return self.issue_session(user_id)
            except sqlite3.IntegrityError:
                return self.send_json(409, {"error": "An account with this email already exists"})

        if path == "/api/auth/login":
            email = str(data.get("email", "")).strip().lower()
            password = str(data.get("password", ""))
            with db() as conn:
                user = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            if not user:
                return self.send_json(401, {"error": "Invalid email or password"})
            candidate = hash_password(password, user["salt"])
            if not hmac.compare_digest(candidate, user["password_hash"]):
                return self.send_json(401, {"error": "Invalid email or password"})
            return self.issue_session(user["id"])

        if path == "/api/auth/logout":
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                with db() as conn:
                    conn.execute("DELETE FROM sessions WHERE token=?", (auth[7:].strip(),))
            return self.send_json(200, {"ok": True})

        user = self.require_user()
        if not user:
            return
        if path == "/api/incidents":
            hazard = str(data.get("hazard", "")).strip()
            severity = str(data.get("severity", "Low")).strip()
            details = str(data.get("details", "")).strip()
            if not hazard:
                return self.send_json(400, {"error": "Hazard is required"})
            if severity not in ("Low", "Medium", "High", "Critical"):
                severity = "Low"
            with db() as conn:
                cursor = conn.execute(
                    "INSERT INTO incidents(user_id,hazard,severity,details,created_at) VALUES(?,?,?,?,datetime('now'))",
                    (user["id"], hazard, severity, details)
                )
                row = conn.execute("SELECT * FROM incidents WHERE id=?", (cursor.lastrowid,)).fetchone()
            return self.send_json(201, dict(row))

        if path == "/api/contacts":
            name = str(data.get("name", "")).strip()
            phone = str(data.get("phone", "")).strip()
            relationship = str(data.get("relationship", "")).strip()
            if not name or not phone:
                return self.send_json(400, {"error": "Name and phone number are required"})
            with db() as conn:
                cursor = conn.execute(
                    "INSERT INTO contacts(user_id,name,phone,relationship,created_at) VALUES(?,?,?,?,datetime('now'))",
                    (user["id"], name, phone, relationship)
                )
                row = conn.execute("SELECT * FROM contacts WHERE id=?", (cursor.lastrowid,)).fetchone()
            return self.send_json(201, dict(row))

        if path == "/api/sos":
            emergency_type = str(data.get("emergency_type", "Other emergency")).strip()
            details = str(data.get("details", "")).strip()
            with db() as conn:
                cursor = conn.execute(
                    "INSERT INTO sos_events(user_id,emergency_type,details,created_at) VALUES(?,?,?,datetime('now'))",
                    (user["id"], emergency_type, details)
                )
                row = conn.execute("SELECT * FROM sos_events WHERE id=?", (cursor.lastrowid,)).fetchone()
            return self.send_json(201, dict(row))

        self.send_json(404, {"error": "Not found"})

    def issue_session(self, user_id):
        token = secrets.token_urlsafe(32)
        with db() as conn:
            conn.execute("INSERT INTO sessions(token,user_id,expires_at) VALUES(?,?,datetime('now','+30 days'))", (token, user_id))
            user = conn.execute("SELECT id,name,email,role,created_at FROM users WHERE id=?", (user_id,)).fetchone()
        self.send_json(200, {"token": token, "user": dict(user)})

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/health":
            try:
                with db() as conn:
                    conn.execute("SELECT 1")
                return self.send_json(HTTPStatus.OK, {"status": "ok"})
            except sqlite3.Error:
                return self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"status": "unavailable"})
        if path.startswith("/api/"):
            user = self.require_user()
            if not user:
                return
            with db() as conn:
                if path == "/api/me":
                    clean = {k: user[k] for k in ("id", "name", "email", "role", "created_at")}
                    return self.send_json(200, {"user": clean})
                if path == "/api/incidents":
                    rows = conn.execute("SELECT * FROM incidents WHERE user_id=? ORDER BY id DESC", (user["id"],)).fetchall()
                    return self.send_json(200, {"items": [dict(r) for r in rows]})
                if path == "/api/contacts":
                    rows = conn.execute("SELECT * FROM contacts WHERE user_id=? ORDER BY id DESC", (user["id"],)).fetchall()
                    return self.send_json(200, {"items": [dict(r) for r in rows]})
                if path == "/api/dashboard":
                    incident_count = conn.execute("SELECT COUNT(*) FROM incidents WHERE user_id=?", (user["id"],)).fetchone()[0]
                    critical_count = conn.execute("SELECT COUNT(*) FROM incidents WHERE user_id=? AND severity='Critical'", (user["id"],)).fetchone()[0]
                    contact_count = conn.execute("SELECT COUNT(*) FROM contacts WHERE user_id=?", (user["id"],)).fetchone()[0]
                    sos_count = conn.execute("SELECT COUNT(*) FROM sos_events WHERE user_id=?", (user["id"],)).fetchone()[0]
                    return self.send_json(200, {"incident_count": incident_count, "critical_count": critical_count, "contact_count": contact_count, "sos_count": sos_count})
            return self.send_json(404, {"error": "Not found"})

        if path == "/":
            self.path = "/index.html"
            return super().do_GET()
        if path == "/index.html":
            return super().do_GET()
        return self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_HEAD(self):
        if urlparse(self.path).path not in ("/", "/index.html"):
            return self.send_error(HTTPStatus.NOT_FOUND)
        self.path = "/index.html"
        return super().do_HEAD()


if __name__ == "__main__":
    DB.parent.mkdir(parents=True, exist_ok=True)
    init_db()
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "4173"))
    server = ThreadingHTTPServer((host, port), SafeHeadServer)
    print(f"SafeHead running at http://{host}:{port}")
    server.serve_forever()
