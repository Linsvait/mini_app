#!/usr/bin/env python3
"""2048 mini-game server: static frontend + accounts + leaderboard.

Zero third-party dependencies: Python 3.10+ standard library only.
Storage: Supabase PostgreSQL via PostgREST (table public.players).

Run:
    python server.py
    -> http://localhost:8000

Environment variables (can also be placed in .env next to server.py):
    PORT                     port to listen on (default 8000)
    HOST                     interface to bind (default 127.0.0.1,
                             or 0.0.0.0 when PORT is set)
    SUPABASE_URL             project URL, e.g. https://<ref>.supa.tatnet.cloud
    SUPABASE_SECRET_KEY      secret/service key (server-side only!)
    APP_SECRET               random secret for tokens and password accounts
    TELEGRAM_BOT_TOKEN       optional: enables verified Telegram initData login
"""

from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
import traceback
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, parse_qsl, urlparse

ROOT = Path(__file__).resolve().parent
INDEX_FILE = ROOT / "index.html"
ENV_FILE = ROOT / ".env"


def load_dotenv(path: Path) -> None:
    """Load KEY=VALUE lines from .env without overriding real environment vars."""
    if not path.is_file():
        return
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        os.environ.setdefault(key, value)


load_dotenv(ENV_FILE)

HOST = os.environ.get("HOST") or ("0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")
PORT = int(os.environ.get("PORT", "8000"))
SUPABASE_URL = (os.environ.get("SUPABASE_URL") or "").strip().rstrip("/")
SUPABASE_SECRET_KEY = (
    os.environ.get("SUPABASE_SECRET_KEY")
    or os.environ.get("SUPABASE_SERVICE_ROLE_KEY")
    or ""
).strip()
APP_SECRET = (os.environ.get("APP_SECRET") or "").strip()
if not APP_SECRET:
    # Stable fallback so tokens/password accounts survive restarts when a
    # dedicated APP_SECRET was not configured, but a dedicated secret is better.
    APP_SECRET = hashlib.sha256(
        ("mini2048-app-secret:" + SUPABASE_SECRET_KEY).encode("utf-8")
    ).hexdigest()
TELEGRAM_BOT_TOKEN = (os.environ.get("TELEGRAM_BOT_TOKEN") or "").strip()

MAX_BODY = 64 * 1024
SESSION_TTL_DAYS = 30
NICKNAME_RE = re.compile(r"^[A-Za-zА-Яа-яЁё0-9_-]{2,20}$")
PASSWORD_MIN = 4
PASSWORD_MAX = 128
MAX_SCORE = 10_000_000
DEFAULT_LIMIT = 50
TELEGRAM_AUTH_MAX_AGE = 24 * 60 * 60

# Web (non-Telegram) accounts derive a deterministic ID in the upper part of
# the signed bigint range. Real Telegram IDs are far below this namespace.
PSEUDO_TELEGRAM_BASE = 1 << 62

PLAYER_COLUMNS = "id,telegram_id,nickname,nickname_key,best_score,games,created_at,updated_at"


class ApiError(Exception):
    def __init__(self, status: int, message: str, code: str = "error"):
        super().__init__(message)
        self.status = status
        self.message = message
        self.code = code


class SupabaseError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


# ---------------------------------------------------------------- helpers ---

def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


# ----------------------------------------------------------- Supabase store ---

class SupabaseStore:
    """Minimal PostgREST client for public.players (stdlib only)."""

    def __init__(self, url: str, key: str, timeout: float = 20.0):
        self.base = url.rstrip("/") + "/rest/v1"
        self.key = key
        self.timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict | None = None,
        body: dict | None = None,
        prefer: str | None = None,
        timeout: float | None = None,
    ):
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data = None
        headers = {
            "apikey": self.key,
            "Authorization": "Bearer " + self.key,
            "Accept": "application/json",
        }
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
        if prefer:
            headers["Prefer"] = prefer

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout if timeout is None else timeout) as resp:
                raw = resp.read()
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                parsed = None
                if raw:
                    try:
                        parsed = json.loads(raw.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        parsed = None
                return resp.status, hdrs, parsed
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            parsed = None
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = None
            code = f"http_{exc.code}"
            message = ""
            if isinstance(parsed, dict):
                code = str(parsed.get("code") or code)
                message = str(parsed.get("message") or "")
            if not message:
                message = raw.decode("utf-8", "replace")[:300]
            raise SupabaseError(exc.code, code, message) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise SupabaseError(0, "network_error", str(exc)) from None

    @staticmethod
    def _rows(data, what: str = "players") -> list[dict]:
        if not isinstance(data, list):
            raise SupabaseError(502, "unexpected_response", f"unexpected response for {what}")
        return [row for row in data if isinstance(row, dict)]

    def _get(self, params: dict) -> list[dict]:
        _, _, data = self._request("GET", "/players", params=params)
        return self._rows(data)

    def _count(self, filters: dict) -> int:
        params = dict(filters)
        params["select"] = "id"
        _, hdrs, _ = self._request(
            "HEAD", "/players", params=params, prefer="count=exact"
        )
        content_range = hdrs.get("content-range") or ""
        if "/" in content_range:
            tail = content_range.rsplit("/", 1)[1].strip()
            if tail.isdigit():
                return int(tail)
        # Fallback for proxies that strip Content-Range on HEAD.
        _, _, data = self._request(
            "GET", "/players", params={**filters, "select": "id"}
        )
        rows = self._rows(data)
        return len(rows)

    def count_players(self) -> int:
        return self._count({})

    def rank_of(self, player: dict) -> int:
        best = int(player["best_score"])
        key = str(player["nickname_key"])
        above = self._count({"best_score": f"gt.{best}"})
        tied_before = self._count(
            {"best_score": f"eq.{best}", "nickname_key": f"lt.{key}"}
        )
        return above + tied_before + 1

    def get_player_by_id(self, player_id: int) -> dict | None:
        rows = self._get(
            {
                "select": PLAYER_COLUMNS,
                "id": f"eq.{int(player_id)}",
                "limit": "1",
            }
        )
        return rows[0] if rows else None

    def get_player_by_telegram_id(self, telegram_id: int) -> dict | None:
        rows = self._get(
            {
                "select": PLAYER_COLUMNS,
                "telegram_id": f"eq.{int(telegram_id)}",
                "limit": "1",
            }
        )
        return rows[0] if rows else None

    def get_player_by_nickname_key(self, nickname_key: str) -> dict | None:
        rows = self._get(
            {
                "select": "id",
                "nickname_key": f"eq.{nickname_key}",
                "limit": "1",
            }
        )
        return rows[0] if rows else None

    def create_player(self, telegram_id: int, nickname: str) -> dict:
        _, _, data = self._request(
            "POST",
            "/players",
            body={"telegram_id": int(telegram_id), "nickname": nickname},
            prefer="return=representation",
        )
        rows = self._rows(data, "create player")
        if not rows:
            raise SupabaseError(502, "unexpected_response", "empty insert response")
        return rows[0]

    def update_player(self, player_id: int, fields: dict) -> dict:
        _, _, data = self._request(
            "PATCH",
            "/players",
            params={"id": f"eq.{int(player_id)}"},
            body=fields,
            prefer="return=representation",
        )
        rows = self._rows(data, "update player")
        if not rows:
            raise SupabaseError(502, "unexpected_response", "empty update response")
        return rows[0]

    def list_leaderboard(self, limit: int) -> list[dict]:
        return self._get(
            {
                "select": "id,nickname,best_score,games",
                "order": "best_score.desc,nickname_key.asc",
                "limit": str(int(limit)),
            }
        )

    def health(self) -> None:
        self._request(
            "HEAD",
            "/players",
            params={"select": "id", "limit": "1"},
            timeout=8,
        )


STORE: SupabaseStore | None = (
    SupabaseStore(SUPABASE_URL, SUPABASE_SECRET_KEY)
    if SUPABASE_URL and SUPABASE_SECRET_KEY
    else None
)


def require_store() -> SupabaseStore:
    if STORE is None:
        raise ApiError(
            503,
            "Рейтинг временно недоступен: база данных не настроена.",
            "storage_unavailable",
        )
    return STORE


# -------------------------------------------------------------- token / auth ---

def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def web_telegram_id(nickname_key: str, password: str) -> int:
    """Deterministic ID for a nickname+password account (no password stored)."""
    message = (
        "mini2048:web-player:v1\0" + nickname_key + "\0" + password
    ).encode("utf-8")
    digest = hmac.new(APP_SECRET.encode("utf-8"), message, hashlib.sha256).digest()
    value = int.from_bytes(digest[:8], "big") & (PSEUDO_TELEGRAM_BASE - 1)
    return PSEUDO_TELEGRAM_BASE | value


def issue_token(player_id: int) -> str:
    now = int(time.time())
    payload = _b64url(
        json.dumps(
            {
                "sub": int(player_id),
                "iat": now,
                "exp": now + SESSION_TTL_DAYS * 86400,
                "jti": secrets.token_urlsafe(9),
            },
            separators=(",", ":"),
        ).encode("utf-8")
    )
    signature = _b64url(
        hmac.new(
            APP_SECRET.encode("utf-8"),
            ("mini2048-token:" + payload).encode("ascii"),
            hashlib.sha256,
        ).digest()
    )
    return payload + "." + signature


def token_player_id(token: str | None) -> int | None:
    if not isinstance(token, str) or token.count(".") != 1:
        return None
    payload_b64, signature = token.split(".", 1)
    expected = _b64url(
        hmac.new(
            APP_SECRET.encode("utf-8"),
            ("mini2048-token:" + payload_b64).encode("ascii"),
            hashlib.sha256,
        ).digest()
    )
    if not hmac.compare_digest(signature, expected):
        return None
    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except (ValueError, binascii.Error, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    sub = payload.get("sub")
    exp = payload.get("exp")
    if isinstance(sub, bool) or not isinstance(sub, int) or sub <= 0:
        return None
    if isinstance(exp, bool) or not isinstance(exp, int) or exp <= int(time.time()):
        return None
    return sub


def player_from_token(store: SupabaseStore, token: str | None) -> dict | None:
    player_id = token_player_id(token)
    if player_id is None:
        return None
    return store.get_player_by_id(player_id)


def user_payload(user: dict, rank: int | None = None) -> dict:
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
TELEGRAM_LIMIT = RateLimiter(max_events=60, window=60.0)
SCORE_LOCK = threading.Lock()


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


def normalize_login_nickname(value) -> str:
    if not isinstance(value, str):
        raise ApiError(400, "Укажите никнейм и пароль", "invalid_credentials")
    return unicodedata.normalize("NFKC", value).strip().casefold()


def register_user(data: dict, client_ip: str):
    if not AUTH_LIMIT.allow("auth:" + client_ip):
        raise ApiError(429, "Слишком много попыток. Подождите минуту.", "rate_limited")

    store = require_store()
    nickname = normalize_nickname(data.get("nickname"))
    password = validate_password(data.get("password"))
    key = nickname.casefold()
    telegram_id = web_telegram_id(key, password)

    try:
        created = store.create_player(telegram_id, nickname)
    except SupabaseError as exc:
        if exc.code == "23505":
            raise ApiError(409, "Этот никнейм уже занят", "nickname_taken") from None
        raise

    token = issue_token(created["id"])
    return 201, {
        "token": token,
        "user": user_payload(created, store.rank_of(created)),
    }


def login_user(data: dict, client_ip: str):
    if not AUTH_LIMIT.allow("auth:" + client_ip):
        raise ApiError(429, "Слишком много попыток. Подождите минуту.", "rate_limited")

    raw_nickname = data.get("nickname")
    raw_password = data.get("password")
    if not isinstance(raw_nickname, str) or not isinstance(raw_password, str):
        raise ApiError(400, "Укажите никнейм и пароль", "invalid_credentials")

    store = require_store()
    key = normalize_login_nickname(raw_nickname)
    user = store.get_player_by_telegram_id(web_telegram_id(key, raw_password))
    if user is None or user.get("nickname_key") != key:
        raise ApiError(401, "Неверный никнейм или пароль", "invalid_credentials")

    token = issue_token(user["id"])
    return 200, {"token": token, "user": user_payload(user, store.rank_of(user))}


def logout_user(token: str | None):
    # Tokens are stateless (signed); the client discards its copy on logout.
    return 200, {"ok": True}


def submit_score(store: SupabaseStore, user: dict, data: dict):
    value = data.get("score")
    if isinstance(value, bool) or not isinstance(value, int):
        raise ApiError(400, "Некорректный счёт", "invalid_score")
    if value < 0 or value > MAX_SCORE:
        raise ApiError(400, "Некорректный счёт", "invalid_score")

    with SCORE_LOCK:
        fresh = store.get_player_by_id(int(user["id"]))
        if fresh is None:
            raise ApiError(401, "Требуется вход", "unauthorized")
        previous_best = int(fresh["best_score"])
        updated = store.update_player(
            int(fresh["id"]),
            {
                "best_score": max(previous_best, value),
                "games": int(fresh["games"]) + 1,
            },
        )
    return 200, {
        "user": user_payload(updated, store.rank_of(updated)),
        "personalBest": value > previous_best,
    }


def leaderboard(store: SupabaseStore, user: dict | None, limit: int):
    rows = store.list_leaderboard(limit)
    total = store.count_players()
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
        payload["me"] = user_payload(user, store.rank_of(user))
    return 200, payload


# ----------------------------------------------------------- Telegram login ---

def verify_telegram_init_data(init_data: str, bot_token: str) -> dict:
    pairs = parse_qsl(init_data, keep_blank_values=True)
    fields: dict[str, str] = {}
    hash_value = ""
    for key, value in pairs:
        if key == "hash":
            hash_value = value
        else:
            fields[key] = value
    if not hash_value:
        raise ApiError(400, "Некорректные данные Telegram", "invalid_telegram_auth")

    data_check_string = "\n".join(f"{key}={fields[key]}" for key in sorted(fields))
    secret_key = hmac.new(
        b"WebAppData", bot_token.encode("utf-8"), hashlib.sha256
    ).digest()
    calculated = hmac.new(
        secret_key, data_check_string.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(calculated, hash_value):
        raise ApiError(401, "Не удалось подтвердить данные Telegram", "invalid_telegram_auth")

    auth_date_raw = fields.get("auth_date")
    if auth_date_raw:
        try:
            auth_date = int(auth_date_raw)
        except ValueError:
            raise ApiError(400, "Некорректные данные Telegram", "invalid_telegram_auth") from None
        if auth_date > int(time.time()) + 300:
            raise ApiError(400, "Некорректные данные Telegram", "invalid_telegram_auth")
        if int(time.time()) - auth_date > TELEGRAM_AUTH_MAX_AGE:
            raise ApiError(401, "Сессия Telegram устарела — переоткрой игру", "telegram_auth_expired")

    user_raw = fields.get("user")
    if not user_raw:
        raise ApiError(400, "Некорректные данные Telegram", "invalid_telegram_auth")
    try:
        user = json.loads(user_raw)
    except json.JSONDecodeError:
        raise ApiError(400, "Некорректные данные Telegram", "invalid_telegram_auth") from None
    if (
        not isinstance(user, dict)
        or isinstance(user.get("id"), bool)
        or not isinstance(user.get("id"), int)
        or user["id"] <= 0
    ):
        raise ApiError(400, "Некорректные данные Telegram", "invalid_telegram_auth")
    return user


def clean_telegram_nickname(raw) -> str:
    if not isinstance(raw, str):
        return ""
    text = unicodedata.normalize("NFKC", raw).strip()
    text = re.sub(r"[^A-Za-zА-Яа-яЁё0-9_-]+", "_", text)
    text = re.sub(r"_+", "_", text).strip("_-")
    return text[:20]


def telegram_nickname_bases(user: dict, telegram_id: int) -> list[str]:
    bases: list[str] = []

    def add(raw) -> None:
        cleaned = clean_telegram_nickname(raw)
        if len(cleaned) >= 2 and cleaned not in bases:
            bases.append(cleaned)

    add(user.get("username"))
    full_name = " ".join(
        part for part in (user.get("first_name"), user.get("last_name"))
        if isinstance(part, str) and part.strip()
    )
    add(full_name)
    add(user.get("first_name"))
    add("player" + str(telegram_id)[-4:])
    if not bases:
        bases.append("player" + str(telegram_id)[-4:].rjust(2, "0"))
    return bases


def pick_telegram_nickname(store: SupabaseStore, user: dict, telegram_id: int) -> str:
    short_suffix = str(telegram_id)[-4:]
    for base in telegram_nickname_bases(user, telegram_id):
        candidates = [base]
        for tail_text in [short_suffix] + [str(n) for n in range(2, 100)]:
            tail = "_" + tail_text
            candidates.append((base[: max(2, 20 - len(tail))] + tail)[:20])
        for candidate in candidates:
            if not NICKNAME_RE.fullmatch(candidate):
                continue
            if store.get_player_by_nickname_key(candidate.casefold()) is None:
                return candidate
    raise ApiError(500, "Не удалось подобрать никнейм", "server_error")


def telegram_login(data: dict, client_ip: str):
    if not TELEGRAM_BOT_TOKEN:
        raise ApiError(
            503,
            "Вход через Telegram пока не настроен на сервере.",
            "telegram_not_configured",
        )
    if not TELEGRAM_LIMIT.allow("tg:" + client_ip):
        raise ApiError(429, "Слишком много попыток. Подождите минуту.", "rate_limited")

    init_data = data.get("initData")
    if not isinstance(init_data, str) or not init_data or len(init_data) > MAX_BODY:
        raise ApiError(400, "Некорректные данные Telegram", "invalid_telegram_auth")

    tg_user = verify_telegram_init_data(init_data, TELEGRAM_BOT_TOKEN)
    telegram_id = int(tg_user["id"])
    if telegram_id >= PSEUDO_TELEGRAM_BASE:
        raise ApiError(400, "Некорректные данные Telegram", "invalid_telegram_auth")

    store = require_store()
    player = store.get_player_by_telegram_id(telegram_id)
    if player is None:
        last_error: SupabaseError | None = None
        for _ in range(5):
            nickname = pick_telegram_nickname(store, tg_user, telegram_id)
            try:
                player = store.create_player(telegram_id, nickname)
                break
            except SupabaseError as exc:
                if exc.code != "23505":
                    raise
                last_error = exc
                player = store.get_player_by_telegram_id(telegram_id)
                if player is not None:
                    break
        if player is None:
            if last_error is not None:
                raise last_error
            raise ApiError(500, "Не удалось создать игрока", "server_error")

    token = issue_token(player["id"])
    return 200, {
        "token": token,
        "user": user_payload(player, store.rank_of(player)),
    }


# ---------------------------------------------------------------- HTTP API ---

class Handler(BaseHTTPRequestHandler):
    server_version = "Mini2048/2.0"
    protocol_version = "HTTP/1.1"

    # ----- low level -----

    def _cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Access-Control-Max-Age", "86400")

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        cache: str = "no-store",
        content_encoding: str | None = None,
        vary: str | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if content_encoding:
            self.send_header("Content-Encoding", content_encoding)
        if vary:
            self.send_header("Vary", vary)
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

    def _require_user(self, store: SupabaseStore):
        user = player_from_token(store, self._token())
        if user is None:
            raise ApiError(401, "Требуется вход", "unauthorized")
        return user

    def _handle_error(self, exc: Exception) -> None:
        if isinstance(exc, ApiError):
            self._json(exc.status, {"error": exc.message, "code": exc.code})
        elif isinstance(exc, SupabaseError):
            sys.stderr.write(
                "supabase error: status=%s code=%s message=%s\n"
                % (exc.status, exc.code, exc.message[:300].replace("\n", " "))
            )
            sys.stderr.flush()
            self._json(
                503,
                {
                    "error": "Рейтинг временно недоступен: база данных не отвечает. Попробуй чуть позже.",
                    "code": "storage_unavailable",
                },
            )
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
                body = INDEX_FILE.read_bytes()
                accept_encoding = self.headers.get("Accept-Encoding", "").lower()
                if "gzip" in accept_encoding:
                    # Сжимаем статику: браузеры шлют Accept-Encoding: gzip,
                    # а туннель не тянет большой несжатый HTML одним сообщением.
                    body = gzip.compress(body, compresslevel=6, mtime=0)
                    self._send_bytes(
                        200,
                        body,
                        "text/html; charset=utf-8",
                        cache="no-cache",
                        content_encoding="gzip",
                        vary="Accept-Encoding",
                    )
                else:
                    self._send_bytes(
                        200,
                        body,
                        "text/html; charset=utf-8",
                        cache="no-cache",
                        vary="Accept-Encoding",
                    )
                return

            if path == "/favicon.ico":
                self._empty(204)
                return

            if path == "/api/health":
                store = require_store()
                store.health()
                self._json(200, {"ok": True, "storage": "supabase", "time": iso(utc_now())})
                return

            if path == "/api/leaderboard":
                qs = parse_qs(parsed.query)
                try:
                    limit = int(qs.get("limit", [str(DEFAULT_LIMIT)])[0])
                except ValueError:
                    limit = DEFAULT_LIMIT
                limit = max(1, min(limit, 100))

                store = require_store()
                user = player_from_token(store, self._token())
                status, payload = leaderboard(store, user, limit)
                self._json(status, payload)
                return

            if path == "/api/me":
                store = require_store()
                user = self._require_user(store)
                self._json(200, {"user": user_payload(user, store.rank_of(user))})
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

            if path == "/api/telegram":
                data = self._read_json()
                status, payload = telegram_login(data, self._client_ip())
                self._json(status, payload)
                return

            if path == "/api/logout":
                self._read_json()
                status, payload = logout_user(self._token())
                self._json(status, payload)
                return

            if path == "/api/score":
                data = self._read_json()
                store = require_store()
                user = self._require_user(store)
                status, payload = submit_score(store, user, data)
                self._json(status, payload)
                return

            self._read_json()
            self._json(404, {"error": "Не найдено", "code": "not_found"})
        except Exception as exc:  # noqa: BLE001
            self._handle_error(exc)


def main() -> None:
    if not INDEX_FILE.is_file():
        print(f"warning: {INDEX_FILE.name} not found next to server.py", file=sys.stderr)
    if STORE is None:
        print(
            "error: SUPABASE_URL and SUPABASE_SECRET_KEY are required (environment or .env).",
            file=sys.stderr,
        )
        raise SystemExit(1)

    try:
        httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    except OSError as exc:
        print(f"error: cannot listen on {HOST}:{PORT} ({exc})", file=sys.stderr)
        print("hint: is another server already running? Set PORT to use another port.", file=sys.stderr)
        raise SystemExit(1)
    httpd.daemon_threads = True
    print(f"2048 server is running: http://localhost:{PORT}")
    print(f"database: Supabase REST ({SUPABASE_URL})")
    if not TELEGRAM_BOT_TOKEN:
        print("telegram login: disabled (TELEGRAM_BOT_TOKEN is not set)")
    print("press Ctrl+C to stop")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping...")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
