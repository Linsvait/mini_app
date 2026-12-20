#!/usr/bin/env python3
"""Integration tests for server.py (stdlib only).

Run:
    python -m unittest -v test_server.py
"""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

_TMP = tempfile.TemporaryDirectory(prefix="mini2048-test-")
os.environ["DB_PATH"] = str(Path(_TMP.name) / "test.db")

import server  # noqa: E402  (imported after DB_PATH is set)


class ServerTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        import logging

        class QuietHandler(server.Handler):
            def log_message(self, format, *args):  # noqa: A002
                pass

        server.init_db()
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
        _TMP.cleanup()

    def setUp(self) -> None:
        conn = sqlite3.connect(server.DB_PATH)
        try:
            conn.execute("DELETE FROM sessions")
            conn.execute("DELETE FROM users")
            conn.execute("DELETE FROM sqlite_sequence")
            conn.commit()
        finally:
            conn.close()
        server.AUTH_LIMIT = server.RateLimiter(1000, 60)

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

    def test_register_returns_session_and_hashes_password(self):
        token, user = self.register("Игрок_1", "secret1")
        self.assertTrue(token)
        self.assertEqual(user["nickname"], "Игрок_1")
        self.assertEqual(user["best"], 0)
        self.assertEqual(user["games"], 0)
        self.assertEqual(user["rank"], 1)

        conn = sqlite3.connect(server.DB_PATH)
        stored = conn.execute("SELECT password_hash FROM users").fetchone()[0]
        conn.close()
        self.assertNotIn("secret1", stored)
        self.assertTrue(stored.startswith(("scrypt$", "pbkdf2$")))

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

    def test_login_me_and_logout(self):
        token, user = self.register("Ник_Тест", "пароль123")

        status, payload, _ = self.request("GET", "/api/me", token=token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["user"]["nickname"], "Ник_Тест")

        status, payload, _ = self.request("GET", "/api/me")
        self.assertEqual(status, 401)
        self.assertEqual(payload["code"], "unauthorized")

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
        status, _, _ = self.request("GET", "/api/me", token=token)
        self.assertEqual(status, 401)

        # Second session from login is still valid.
        status, _, _ = self.request("GET", "/api/me", token=token2)
        self.assertEqual(status, 200)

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

    def test_password_verification_with_pbkdf2_hash(self):
        import hashlib

        salt = b"0123456789abcdef"
        digest = hashlib.pbkdf2_hmac("sha256", b"secret1", salt, 1000, dklen=32)
        stored = f"pbkdf2$1000${salt.hex()}${digest.hex()}"
        self.assertTrue(server.verify_password("secret1", stored))
        self.assertFalse(server.verify_password("wrong", stored))
        self.assertFalse(server.verify_password("secret1", "garbage"))
        self.assertFalse(server.verify_password("secret1", "scrypt$bad"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
