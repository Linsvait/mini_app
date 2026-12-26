#!/usr/bin/env python3
"""Integration tests for server.py (stdlib only, in-memory store).

Run:
    python -m unittest -v test_server.py
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import json
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

import server


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class MemoryStore:
    """In-memory implementation of the store interface used by server.py."""

    def __init__(self):
        self.rows: list[dict] = []
        self.next_id = 1
        self.lock = threading.RLock()

    def create_player(self, telegram_id: int, nickname: str) -> dict:
        with self.lock:
            key = nickname.lower()
            if any(int(row["telegram_id"]) == int(telegram_id) for row in self.rows):
                raise server.SupabaseError(409, "23505", "duplicate telegram_id")
            if any(row["nickname_key"] == key for row in self.rows):
                raise server.SupabaseError(409, "23505", "duplicate nickname_key")
            stamp = now_iso()
            row = {
                "id": self.next_id,
                "telegram_id": int(telegram_id),
                "nickname": nickname,
                "nickname_key": key,
                "best_score": 0,
                "games": 0,
                "created_at": stamp,
                "updated_at": stamp,
            }
            self.next_id += 1
            self.rows.append(row)
            return dict(row)

    def get_player_by_id(self, player_id: int) -> dict | None:
        with self.lock:
            for row in self.rows:
                if row["id"] == int(player_id):
                    return dict(row)
        return None

    def get_player_by_telegram_id(self, telegram_id: int) -> dict | None:
        with self.lock:
            for row in self.rows:
                if row["telegram_id"] == int(telegram_id):
                    return dict(row)
        return None

    def get_player_by_nickname_key(self, nickname_key: str) -> dict | None:
        with self.lock:
            for row in self.rows:
                if row["nickname_key"] == nickname_key:
                    return {"id": row["id"]}
        return None

    def update_player(self, player_id: int, fields: dict) -> dict:
        with self.lock:
            for row in self.rows:
                if row["id"] == int(player_id):
                    row.update(fields)
                    row["updated_at"] = now_iso()
                    return dict(row)
        raise server.SupabaseError(404, "not_found", "player not found")

    def list_leaderboard(self, limit: int) -> list[dict]:
        with self.lock:
            rows = sorted(
                self.rows,
                key=lambda row: (-row["best_score"], row["nickname_key"]),
            )
            return [dict(row) for row in rows[: int(limit)]]

    def count_players(self) -> int:
        with self.lock:
            return len(self.rows)

    def rank_of(self, player: dict) -> int:
        with self.lock:
            best = player["best_score"]
            key = player["nickname_key"]
            before = sum(
                1
                for row in self.rows
                if row["best_score"] > best
                or (row["best_score"] == best and row["nickname_key"] < key)
            )
            return before + 1

    def health(self) -> None:
        return None


def sign_init_data(user: dict, bot_token: str, auth_date: int | None = None) -> str:
    fields = {
        "auth_date": str(int(time.time()) if auth_date is None else auth_date),
        "query_id": "AAHdF6IQAAAAAN0XohDhrOrc",
        "user": json.dumps(user, ensure_ascii=False, separators=(",", ":")),
    }
    data_check = "\n".join(f"{key}={fields[key]}" for key in sorted(fields))
    secret = hmac.new(b"WebAppData", bot_token.encode("utf-8"), hashlib.sha256).digest()
    fields["hash"] = hmac.new(secret, data_check.encode("utf-8"), hashlib.sha256).hexdigest()
    return urllib.parse.urlencode(fields)


class ServerTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        class QuietHandler(server.Handler):
            def log_message(self, format, *args):  # noqa: A002
                pass

        cls.httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
        cls.httpd.daemon_threads = True
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=5)

    def setUp(self) -> None:
        server.STORE = MemoryStore()
        server.APP_SECRET = "unit-test-secret-not-for-production"
        server.TELEGRAM_BOT_TOKEN = ""
        server.AUTH_LIMIT = server.RateLimiter(1000, 60)
        server.TELEGRAM_LIMIT = server.RateLimiter(1000, 60)

    # ------------------------------------------------------------ helpers --

    def request(self, method: str, path: str, body=None, token: str | None = None):
        data = None
        headers = {"Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                raw = resp.read()
                ctype = resp.headers.get("Content-Type", "")
                return resp.status, (json.loads(raw) if "json" in ctype and raw else raw), resp.headers
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                payload = json.loads(raw)
            except ValueError:
                payload = raw
            return exc.code, payload, exc.headers

    def register(self, nickname="Player1", password="secret1"):
        status, payload, _ = self.request(
            "POST", "/api/register", {"nickname": nickname, "password": password}
        )
        self.assertEqual(status, 201, payload)
        return payload["token"], payload["user"]

    # -------------------------------------------------------------- tests --

    def test_serves_game_and_health(self):
        status, body, headers = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers.get("Content-Type", ""))
        self.assertIn("2048".encode(), body)

        status, payload, _ = self.request("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])

        status, payload, _ = self.request("GET", "/api/nope")
        self.assertEqual(status, 404)
        self.assertEqual(payload["code"], "not_found")

    def test_static_html_gzip(self):
        req = urllib.request.Request(self.base + "/", headers={"Accept-Encoding": "gzip"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.headers.get("Content-Encoding"), "gzip")
            self.assertIn("Accept-Encoding", resp.headers.get("Vary", ""))
            raw = resp.read()
        body = gzip.decompress(raw).decode("utf-8")
        self.assertIn("2048", body)
        self.assertLess(len(raw), len(body.encode("utf-8")))

    def test_register_returns_token_and_user(self):
        token, user = self.register("Игрок_1", "secret1")
        self.assertTrue(token)
        self.assertEqual(user["nickname"], "Игрок_1")
        self.assertEqual(user["best"], 0)
        self.assertEqual(user["games"], 0)
        self.assertEqual(user["rank"], 1)

        stored = server.STORE.rows[0]
        self.assertNotIn("password", stored)
        self.assertEqual(stored["telegram_id"], server.web_telegram_id("игрок_1", "secret1"))

    def test_register_validation(self):
        cases = [
            ({"nickname": "a", "password": "secret1"}, "invalid_nickname"),
            ({"nickname": "bad name!", "password": "secret1"}, "invalid_nickname"),
            ({"nickname": "x" * 21, "password": "secret1"}, "invalid_nickname"),
            ({"nickname": 123, "password": "secret1"}, "invalid_nickname"),
            ({"nickname": "Player1", "password": "123"}, "invalid_password"),
            ({"nickname": "Player1", "password": "x" * 129}, "invalid_password"),
            ({"nickname": "Player1"}, "invalid_password"),
        ]
        for body, code in cases:
            status, payload, _ = self.request("POST", "/api/register", body)
            self.assertEqual(status, 400, (body, payload))
            self.assertEqual(payload["code"], code, (body, payload))

    def test_duplicate_nickname_is_case_insensitive(self):
        self.register("PlayerOne", "secret1")
        for nickname in ("PlayerOne", "playerone", "PLAYERONE"):
            status, payload, _ = self.request(
                "POST", "/api/register", {"nickname": nickname, "password": "other-pass"}
            )
            self.assertEqual(status, 409, payload)
            self.assertEqual(payload["code"], "nickname_taken")

    def test_login_and_me(self):
        token, user = self.register("Ник_Тест", "пароль123")

        status, payload, _ = self.request("GET", "/api/me", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["user"]["nickname"], "Ник_Тест")

        status, payload, _ = self.request("GET", "/api/me")
        self.assertEqual(status, 401)
        self.assertEqual(payload["code"], "unauthorized")

        status, payload, _ = self.request("GET", "/api/me", token="garbage.token")
        self.assertEqual(status, 401)

        status, payload, _ = self.request(
            "POST", "/api/login", {"nickname": "ник_тест", "password": "пароль123"}
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(payload["user"]["id"], user["id"])
        token2 = payload["token"]
        self.assertNotEqual(token, token2)

        for body in (
            {"nickname": "Ник_Тест", "password": "wrong-pass"},
            {"nickname": "no-such-user", "password": "пароль123"},
            {"nickname": "Ник_Тест"},
        ):
            status, payload, _ = self.request("POST", "/api/login", body)
            self.assertIn(status, (400, 401), body)
            self.assertNotIn("token", payload)

        status, payload, _ = self.request("POST", "/api/logout", {}, token=token)
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])
        status, _, _ = self.request("GET", "/api/me", token=token2)
        self.assertEqual(status, 200)

    def test_token_tampering_and_expiry(self):
        self.register("TokenGuy", "secret1")
        player_id = server.STORE.rows[0]["id"]
        token = server.issue_token(player_id)
        self.assertEqual(server.token_player_id(token), player_id)

        payload_b64, sig = token.split(".")
        tampered_sig = sig[:-1] + ("A" if sig[-1] != "A" else "B")
        self.assertIsNone(server.token_player_id(payload_b64 + "." + tampered_sig))
        self.assertIsNone(server.token_player_id("not-a-token"))
        self.assertIsNone(server.token_player_id(None))

        old_secret = server.APP_SECRET
        try:
            server.APP_SECRET = "another-secret"
            self.assertIsNone(server.token_player_id(token))
        finally:
            server.APP_SECRET = old_secret

    def test_score_submission(self):
        token, _ = self.register("Scorer", "secret1")

        status, payload, _ = self.request("POST", "/api/score", {"score": 100})
        self.assertEqual(status, 401)

        for bad in ("100", -1, True, 10.5, None, server.MAX_SCORE + 1):
            status, payload, _ = self.request("POST", "/api/score", {"score": bad}, token=token)
            self.assertEqual(status, 400, (bad, payload))
            self.assertEqual(payload["code"], "invalid_score")

        status, payload, _ = self.request("POST", "/api/score", {"score": 120}, token=token)
        self.assertEqual(status, 200, payload)
        self.assertEqual(payload["user"]["best"], 120)
        self.assertEqual(payload["user"]["games"], 1)
        self.assertTrue(payload["personalBest"])

        status, payload, _ = self.request("POST", "/api/score", {"score": 80}, token=token)
        self.assertEqual(status, 200, payload)
        self.assertEqual(payload["user"]["best"], 120)
        self.assertEqual(payload["user"]["games"], 2)
        self.assertFalse(payload["personalBest"])

        status, payload, _ = self.request("POST", "/api/score", {"score": 0}, token=token)
        self.assertEqual(status, 200, payload)
        self.assertEqual(payload["user"]["best"], 120)
        self.assertEqual(payload["user"]["games"], 3)
        self.assertFalse(payload["personalBest"])

        status, payload, _ = self.request("POST", "/api/score", {"score": 500}, token=token)
        self.assertEqual(status, 200, payload)
        self.assertEqual(payload["user"]["best"], 500)
        self.assertEqual(payload["user"]["games"], 4)
        self.assertTrue(payload["personalBest"])

    def test_leaderboard_order_rank_and_me(self):
        t_ann, _ = self.register("Ann", "secret1")
        t_bob, _ = self.register("bob", "secret1")
        t_vas, _ = self.register("Вася", "secret1")
        t_zed, _ = self.register("Zed", "secret1")

        scores = {"Ann": 500, "bob": 500, "Вася": 900, "Zed": 100}
        for name, token in (("Ann", t_ann), ("bob", t_bob), ("Вася", t_vas), ("Zed", t_zed)):
            status, payload, _ = self.request("POST", "/api/score", {"score": scores[name]}, token=token)
            self.assertEqual(status, 200, payload)

        # Guest view: best desc, then nickname_key asc (Ann before bob on tie).
        status, payload, _ = self.request("GET", "/api/leaderboard")
        self.assertEqual(status, 200)
        self.assertEqual(payload["total"], 4)
        self.assertIsNone(payload["me"])
        self.assertEqual(
            [(row["rank"], row["nickname"], row["best"]) for row in payload["leaders"]],
            [(1, "Вася", 900), (2, "Ann", 500), (3, "bob", 500), (4, "Zed", 100)],
        )
        self.assertEqual(payload["leaders"][0]["games"], 1)

        # Logged-in view includes "me" with the correct rank.
        status, payload, _ = self.request("GET", "/api/leaderboard?limit=2", token=t_bob)
        self.assertEqual(status, 200)
        self.assertEqual(len(payload["leaders"]), 2)
        self.assertEqual(payload["me"]["nickname"], "bob")
        self.assertEqual(payload["me"]["rank"], 3)

        # Invalid/expired token just yields guest view.
        status, payload, _ = self.request("GET", "/api/leaderboard", token="not-a-token")
        self.assertEqual(status, 200)
        self.assertIsNone(payload["me"])

    def test_rate_limit(self):
        server.AUTH_LIMIT = server.RateLimiter(2, 60)
        for _ in range(2):
            status, _, _ = self.request(
                "POST", "/api/login", {"nickname": "ghost", "password": "whatever"}
            )
            self.assertEqual(status, 401)
        status, payload, _ = self.request(
            "POST", "/api/login", {"nickname": "ghost", "password": "whatever"}
        )
        self.assertEqual(status, 429)
        self.assertEqual(payload["code"], "rate_limited")

    def test_malformed_json_and_cors(self):
        req = urllib.request.Request(
            self.base + "/api/register",
            data=b"{not json",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=10)
        self.assertEqual(ctx.exception.code, 400)
        payload = json.loads(ctx.exception.read())
        self.assertEqual(payload["code"], "bad_json")
        ctx.exception.close()

        status, _, headers = self.request("OPTIONS", "/api/leaderboard")
        self.assertEqual(status, 204)
        self.assertEqual(headers.get("Access-Control-Allow-Origin"), "*")

    def test_telegram_login_and_nickname_fallback(self):
        server.TELEGRAM_BOT_TOKEN = "123456:test-bot-token"
        tg_user = {
            "id": 987654321,
            "first_name": "Иван",
            "last_name": "Петров",
            "username": "ivan_p",
        }
        init_data = sign_init_data(tg_user, server.TELEGRAM_BOT_TOKEN)

        status, payload, _ = self.request("POST", "/api/telegram", {"initData": init_data})
        self.assertEqual(status, 200, payload)
        self.assertEqual(payload["user"]["nickname"], "ivan_p")
        token = payload["token"]
        first_id = payload["user"]["id"]

        status, me, _ = self.request("GET", "/api/me", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(me["user"]["id"], first_id)

        # Repeated login returns the same player even if profile fields changed.
        tg_user2 = dict(tg_user, username="changed_name")
        status, payload2, _ = self.request(
            "POST", "/api/telegram", {"initData": sign_init_data(tg_user2, server.TELEGRAM_BOT_TOKEN)}
        )
        self.assertEqual(status, 200, payload2)
        self.assertEqual(payload2["user"]["id"], first_id)
        self.assertEqual(payload2["user"]["nickname"], "ivan_p")

        # A different Telegram user with the same username gets a free variant.
        other = {"id": 111222333, "first_name": "Ivan", "username": "ivan_p"}
        status, other_payload, _ = self.request(
            "POST", "/api/telegram", {"initData": sign_init_data(other, server.TELEGRAM_BOT_TOKEN)}
        )
        self.assertEqual(status, 200, other_payload)
        self.assertNotEqual(other_payload["user"]["id"], first_id)
        self.assertNotEqual(other_payload["user"]["nickname"], "ivan_p")
        self.assertTrue(other_payload["user"]["nickname"].startswith("ivan_p_"))

        # Invalid signature / expired auth_date / unconfigured bot token.
        bad = init_data.replace("hash=", "hash=0")
        status, payload, _ = self.request("POST", "/api/telegram", {"initData": bad})
        self.assertEqual(status, 401, payload)
        self.assertEqual(payload["code"], "invalid_telegram_auth")

        old = sign_init_data(tg_user, server.TELEGRAM_BOT_TOKEN, auth_date=int(time.time()) - 90000)
        status, payload, _ = self.request("POST", "/api/telegram", {"initData": old})
        self.assertEqual(status, 401, payload)
        self.assertEqual(payload["code"], "telegram_auth_expired")

        server.TELEGRAM_BOT_TOKEN = ""
        status, payload, _ = self.request("POST", "/api/telegram", {"initData": init_data})
        self.assertEqual(status, 503, payload)
        self.assertEqual(payload["code"], "telegram_not_configured")


if __name__ == "__main__":
    unittest.main(verbosity=2)
