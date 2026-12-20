#!/usr/bin/env python3
"""2048 mini-game server: static frontend + accounts + leaderboard.

Zero third-party dependencies: Python 3.10+ standard library only.
Storage: SQLite (./data/leaderboard.db by default).

Run:
    python server.py
    -> http://localhost:8000

Environment variables:
    PORT      port to listen on (default 8000)
    HOST      interface to bind (default 127.0.0.1, or 0.0.0.0 when PORT is set)
    DB_PATH   path to the SQLite database file
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import traceback
import unicodedata
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent
INDEX_FILE = ROOT / "index.html"
DB_PATH = Path(os.environ.get("DB_PATH") or (ROOT / "data" / "leaderboard.db"))
HOST = os.environ.get("HOST") or ("0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")
PORT = int(os.environ.get("PORT", "8000"))

MAX_BODY = 16 * 1024
SESSION_TTL_DAYS = 30
NICKNAME_RE = re.compile(r"^[A-Za-zА-Яа-яЁё0-9_-]{2,20}$")
PASSWORD_MIN = 4
PASSWORD_MAX = 128
MAX_SCORE = 10_000_000
DEFAULT_LIMIT = 50

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nickname TEXT NOT NULL,
    nickname_key TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    best_score INTEGER NOT NULL DEFAULT 0,
    games INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_users_best ON users (best_score DESC, nickname_key ASC);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id);
"""


class ApiError(Exception):
    def __init__(self, status: int, message: str, code: str = "error"):
        super().__init__(message)
        self.status = status
        self.message = message
        self.code = code


# ---------------------------------------------------------------- helpers ---

def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 10000")
    return conn


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = connect()
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()


PBKDF2_ITERATIONS = 310_000


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    if hasattr(hashlib, "scrypt"):
        n, r, p = 2 ** 14, 8, 1
        digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32)
        return f"scrypt${n}${r}${p}${salt.hex()}${digest.hex()}"
    # Portable fallback for Python builds without OpenSSL scrypt.
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=32)
    return f"pbkdf2${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        parts = stored.split("$")
        scheme = parts[0] if parts else ""
        if scheme == "scrypt" and len(parts) == 6:
            _, n_s, r_s, p_s, salt_hex, digest_hex = parts
            n, r, p = int(n_s), int(r_s), int(p_s)
            salt = bytes.fromhex(salt_hex)
            expected = bytes.fromhex(digest_hex)
            actual = hashlib.scrypt(
                password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=len(expected)
            )
            return hmac.compare_digest(actual, expected)
        if scheme == "pbkdf2" and len(parts) == 4:
            _, iter_s, salt_hex, digest_hex = parts
            salt = bytes.fromhex(salt_hex)
            expected = bytes.fromhex(digest_hex)
            actual = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt, int(iter_s), dklen=len(expected)
            )
            return hmac.compare_digest(actual, expected)
        return False
    except (ValueError, TypeError, AttributeError):
        return False


# Used to keep login timing similar for existing and missing nicknames.
DUMMY_HASH = hash_password("not-a-real-password")


def create_session(conn: sqlite3.Connection, user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    now = utc_now()
    conn.execute(
        "INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
        (token, user_id, iso(now), iso(now + timedelta(days=SESSION_TTL_DAYS))),
    )
    return token


def user_from_token(conn: sqlite3.Connection, token: str | None):
    if not token:
        return None
    row = conn.execute(
        "SELECT s.expires_at AS session_expires, u.* FROM sessions s "
        "JOIN users u ON u.id = s.user_id WHERE s.token = ?",
        (token,),
    ).fetchone()
    if row is None:
        return None
    if row["session_expires"] <= iso(utc_now()):
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
        conn.commit()
        return None
    return row


def rank_of(conn: sqlite3.Connection, user) -> int:
    row = conn.execute(
        "SELECT COUNT(*) + 1 AS r FROM users "
        "WHERE best_score > ? OR (best_score = ? AND nickname_key < ?)",
        (user["best_score"], user["best_score"], user["nickname_key"]),
    ).fetchone()
    return int(row["r"])


def user_payload(user, rank: int | None = None) -> dict:
    data = {
        "id": user["id"],
        "nickname": user["nickname"],
        "best": user["best_score"],
        "games": user["games"],
    }
    if rank is not None:
        data["rank"] = rank
    return data


class RateLimiter:
    """Tiny in-memory limiter: max_events per window seconds per key."""

    def __init__(self, max_events: int, window: float):
        self.max_events = max_events
        self.window = window
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.max_events:
                return False
            q.append(now)
            return True


AUTH_LIMIT = RateLimiter(max_events=30, window=60.0)


# ------------------------------------------------------------- operations ---

def normalize_nickname(value) -> str:
    if not isinstance(value, str):
        raise ApiError(400, "Укажите никнейм", "invalid_nickname")
    nickname = unicodedata.normalize("NFKC", value).strip()
    if not NICKNAME_RE.fullmatch(nickname):
        raise ApiError(
            400,
            "Никнейм: 2–20 символов — буквы, цифры, «_» или «-»",
            "invalid_nickname",
        )
    return nickname


def validate_password(value) -> str:
    if not isinstance(value, str) or not (PASSWORD_MIN <= len(value) <= PASSWORD_MAX):
        raise ApiError(
            400,
            f"Пароль должен быть от {PASSWORD_MIN} до {PASSWORD_MAX} символов",
            "invalid_password",
        )
    return value


def register_user(data: dict, client_ip: str):
    if not AUTH_LIMIT.allow("auth:" + client_ip):
        raise ApiError(429, "Слишком много попыток. Подождите минуту.", "rate_limited")

    nickname = normalize_nickname(data.get("nickname"))
    password = validate_password(data.get("password"))
    key = nickname.casefold()
    now = iso(utc_now())

    conn = connect()
    try:
        try:
            cur = conn.execute(
                "INSERT INTO users (nickname, nickname_key, password_hash, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (nickname, key, hash_password(password), now, now),
            )
        except sqlite3.IntegrityError:
            raise ApiError(409, "Этот никнейм уже занят", "nickname_taken")

        user_id = cur.lastrowid
        token = create_session(conn, user_id)
        conn.commit()
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return 201, {"token": token, "user": user_payload(user, rank_of(conn, user))}
    finally:
        conn.close()


def login_user(data: dict, client_ip: str):
    if not AUTH_LIMIT.allow("auth:" + client_ip):
        raise ApiError(429, "Слишком много попыток. Подождите минуту.", "rate_limited")

    raw_nickname = data.get("nickname")
    raw_password = data.get("password")
    if not isinstance(raw_nickname, str) or not isinstance(raw_password, str):
        raise ApiError(400, "Укажите никнейм и пароль", "invalid_credentials")

    key = unicodedata.normalize("NFKC", raw_nickname).strip().casefold()
    conn = connect()
    try:
        user = conn.execute("SELECT * FROM users WHERE nickname_key = ?", (key,)).fetchone()
        stored = user["password_hash"] if user is not None else DUMMY_HASH
        password_ok = verify_password(raw_password, stored)
        if user is None or not password_ok:
            raise ApiError(401, "Неверный никнейм или пароль", "invalid_credentials")

        token = create_session(conn, user["id"])
        conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (iso(utc_now()),))
        conn.commit()
        return 200, {"token": token, "user": user_payload(user, rank_of(conn, user))}
    finally:
        conn.close()


def logout_user(token: str | None):
    if token:
        conn = connect()
        try:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()
        finally:
            conn.close()
    return 200, {"ok": True}


def submit_score(conn: sqlite3.Connection, user, data: dict):
    value = data.get("score")
    if isinstance(value, bool) or not isinstance(value, int):
        raise ApiError(400, "Некорректный счёт", "invalid_score")
    if value < 0 or value > MAX_SCORE:
        raise ApiError(400, "Некорректный счёт", "invalid_score")

    previous_best = user["best_score"]
    conn.execute(
        "UPDATE users SET best_score = MAX(best_score, ?), games = games + 1, updated_at = ? "
        "WHERE id = ?",
        (value, iso(utc_now()), user["id"]),
    )
    conn.commit()
    updated = conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
    return 200, {
        "user": user_payload(updated, rank_of(conn, updated)),
        "personalBest": value > previous_best,
    }


def leaderboard(conn: sqlite3.Connection, user, limit: int):
    total = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
    rows = conn.execute(
        "SELECT id, nickname, best_score, games FROM users "
        "ORDER BY best_score DESC, nickname_key ASC LIMIT ?",
        (limit,),
    ).fetchall()
    leaders = [
        {
            "rank": i + 1,
            "id": row["id"],
            "nickname": row["nickname"],
            "best": row["best_score"],
            "games": row["games"],
        }
        for i, row in enumerate(rows)
    ]
    payload = {"leaders": leaders, "total": int(total), "me": None}
    if user is not None:
        payload["me"] = user_payload(user, rank_of(conn, user))
    return 200, payload


# ---------------------------------------------------------------- HTTP API ---

class Handler(BaseHTTPRequestHandler):
    server_version = "Mini2048/1.0"
    protocol_version = "HTTP/1.1"

    # ----- low level -----

    def _cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Access-Control-Max-Age", "86400")

    def _send_bytes(self, status: int, body: bytes, content_type: str, cache: str = "no-store") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self._cors_headers()
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        # On errors after a POST we may not have consumed the request body:
        # close the connection so keep-alive cannot get out of sync.
        if self.command == "POST" and status >= 400:
            self.close_connection = True
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _empty(self, status: int) -> None:
        self.send_response(status)
        self._cors_headers()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _client_ip(self) -> str:
        peer = self.client_address[0]
        # Behind a local reverse proxy / tunnel (e.g. cloudflared on the same machine)
        # take the real client address from its headers so rate limiting is per user.
        if peer in ("127.0.0.1", "::1"):
            cf_ip = (self.headers.get("CF-Connecting-IP") or "").strip()
            if cf_ip:
                return cf_ip[:64]
            xff = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
            if xff:
                return xff[:64]
        return peer

    def _token(self) -> str | None:
        header = self.headers.get("Authorization", "")
        if header.lower().startswith("bearer "):
            return header[7:].strip() or None
        return None

    def _read_json(self) -> dict:
        raw_len = self.headers.get("Content-Length")
        try:
            length = int(raw_len or 0)
        except ValueError:
            raise ApiError(400, "Некорректный запрос", "bad_request")
        if length <= 0:
            return {}
        if length > MAX_BODY:
            raise ApiError(413, "Слишком большой запрос", "too_large")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ApiError(400, "Некорректный JSON", "bad_json")
        if not isinstance(data, dict):
            raise ApiError(400, "Некорректный запрос", "bad_request")
        return data

    def _require_user(self, conn: sqlite3.Connection):
        user = user_from_token(conn, self._token())
        if user is None:
            raise ApiError(401, "Требуется вход", "unauthorized")
        return user

    def _handle_error(self, exc: Exception) -> None:
        if isinstance(exc, ApiError):
            self._json(exc.status, {"error": exc.message, "code": exc.code})
        else:
            traceback.print_exc()
            self._json(500, {"error": "Внутренняя ошибка сервера", "code": "server_error"})

    # ----- verbs -----

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._empty(204)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            if path in ("/", "/index.html"):
                if not INDEX_FILE.is_file():
                    self._json(404, {"error": "index.html не найден", "code": "not_found"})
                    return
                self._send_bytes(200, INDEX_FILE.read_bytes(), "text/html; charset=utf-8", cache="no-cache")
                return

            if path == "/favicon.ico":
                self._empty(204)
                return

            if path == "/api/health":
                self._json(200, {"ok": True, "time": iso(utc_now())})
                return

            if path == "/api/leaderboard":
                qs = parse_qs(parsed.query)
                try:
                    limit = int(qs.get("limit", [str(DEFAULT_LIMIT)])[0])
                except ValueError:
                    limit = DEFAULT_LIMIT
                limit = max(1, min(limit, 100))

                conn = connect()
                try:
                    user = user_from_token(conn, self._token())
                    status, payload = leaderboard(conn, user, limit)
                    self._json(status, payload)
                finally:
                    conn.close()
                return

            if path == "/api/me":
                conn = connect()
                try:
                    user = self._require_user(conn)
                    self._json(200, {"user": user_payload(user, rank_of(conn, user))})
                finally:
                    conn.close()
                return

            if path.startswith("/api/"):
                self._json(404, {"error": "Не найдено", "code": "not_found"})
                return

            self._json(404, {"error": "Не найдено", "code": "not_found"})
        except Exception as exc:  # noqa: BLE001
            self._handle_error(exc)

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        try:
            if path == "/api/register":
                data = self._read_json()
                status, payload = register_user(data, self._client_ip())
                self._json(status, payload)
                return

            if path == "/api/login":
                data = self._read_json()
                status, payload = login_user(data, self._client_ip())
                self._json(status, payload)
                return

            if path == "/api/logout":
                self._read_json()
                status, payload = logout_user(self._token())
                self._json(status, payload)
                return

            if path == "/api/score":
                data = self._read_json()
                conn = connect()
                try:
                    user = self._require_user(conn)
                    status, payload = submit_score(conn, user, data)
                    self._json(status, payload)
                finally:
                    conn.close()
                return

            self._read_json()
            self._json(404, {"error": "Не найдено", "code": "not_found"})
        except Exception as exc:  # noqa: BLE001
            self._handle_error(exc)


def main() -> None:
    init_db()
    if not INDEX_FILE.is_file():
        print(f"warning: {INDEX_FILE.name} not found next to server.py", file=sys.stderr)

    try:
        httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    except OSError as exc:
        print(f"error: cannot listen on {HOST}:{PORT} ({exc})", file=sys.stderr)
        print("hint: is another server already running? Set PORT to use another port.", file=sys.stderr)
        raise SystemExit(1)
    httpd.daemon_threads = True
    print(f"2048 server is running: http://localhost:{PORT}")
    print(f"database: {DB_PATH}")
    print("press Ctrl+C to stop")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping...")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
