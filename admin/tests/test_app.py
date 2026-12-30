"""Integration tests for the admin HTTP server."""
from __future__ import annotations

import http.client
import json
import pathlib
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import app  # noqa: E402
import auth  # noqa: E402


class ServerFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        static = self.root / "static"
        static.mkdir()
        (static / "index.html").write_text("<!doctype html><title>ArtexPot Admin</title>", encoding="utf-8")
        (static / "app.js").write_text("/* test */", encoding="utf-8")
        (static / "favicon.svg").write_text("<svg xmlns='http://www.w3.org/2000/svg'/>", encoding="utf-8")
        self.static = static
        self.data = self.root / "data"
        self.data.mkdir()
        self.env = {
            "ADMIN_USERNAME": "admin",
            "ADMIN_PASSWORD_HASH": auth.hash_password("correct-password", iterations=10_000),
            "ADMIN_SESSION_SECRET": "s" * 64,
            "ADMIN_TLS": "off",
            "ADMIN_BIND": "127.0.0.1",
            "ADMIN_PORT": "0",
            "ADMIN_DATA_DIR": str(self.data),
            "ADMIN_STATIC_DIR": str(static),
            "ADMIN_SNAPSHOT_MAX_AGE": "30",
            "ADMIN_LOGIN_MAX_FAILURES": "5",
            "ADMIN_LOGIN_LOCKOUT": "300",
        }
        self.write_snapshot()
        self.server = None
        self.thread = None
        self._start_server()

    def tearDown(self):
        self._stop_server()
        self.tmp.cleanup()

    def write_snapshot(self, generated_epoch: float | None = None):
        snapshot = {
            "version": 1,
            "generated_at": "2026-12-30T10:00:00Z",
            "generated_epoch": time.time() if generated_epoch is None else generated_epoch,
            "server": {"host": "175.18.50.203", "admin_port": 18444},
            "summary": {"honeypots_up": 6, "honeypots_total": 6, "health": "ok"},
            "services": [],
            "attackers": [],
            "events": [],
            "beacons": [],
            "canaries": [],
            "sessions": [],
            "shell_sessions": [],
            "evidence": [],
            "collector": {"last_success_at": "2026-12-30T10:00:00Z"},
        }
        (self.data / "snapshot.json").write_text(json.dumps(snapshot), encoding="utf-8")

    def _start_server(self):
        config = app.Config(self.env)
        self.server = app.make_server(config)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def _stop_server(self):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        if self.thread is not None:
            self.thread.join(timeout=2)
            self.thread = None

    def request(self, method: str, path: str, body=None, headers: dict | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        payload = None
        request_headers = dict(headers or {})
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            request_headers.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=payload, headers=request_headers)
        response = conn.getresponse()
        raw = response.read()
        result = (response.status, {k.lower(): v for k, v in response.getheaders()}, raw)
        conn.close()
        return result

    def login(self, password: str = "correct-password"):
        status, headers, raw = self.request("POST", "/api/login", {"username": "admin", "password": password})
        cookie = None
        if status == 200:
            cookie = headers["set-cookie"].split(";", 1)[0]
        return status, headers, raw, cookie


class ApiTests(ServerFixture):
    def test_healthz_is_public_and_has_security_headers(self):
        status, headers, raw = self.request("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["ok"])
        self.assertIn("default-src 'self'", headers["content-security-policy"])
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertEqual(headers["cache-control"], "no-store")

    def test_snapshot_requires_authentication(self):
        status, _, raw = self.request("GET", "/api/snapshot")
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(raw)["error"], "authentication_required")
        status, _, raw = self.request("GET", "/api/me")
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(raw)["authenticated"])

    def test_login_wrong_password_then_success_and_snapshot(self):
        status, _, raw, _ = self.login("wrong")
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(raw)["error"], "invalid_credentials")
        status, headers, raw, cookie = self.login()
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["ok"])
        self.assertIsNotNone(cookie)
        self.assertIn("HttpOnly", headers["set-cookie"])
        self.assertIn("SameSite=Strict", headers["set-cookie"])
        self.assertNotIn("Secure", headers["set-cookie"])
        status, _, raw = self.request("GET", "/api/me", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["authenticated"])
        status, headers, raw = self.request("GET", "/api/snapshot", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        data = json.loads(raw)
        self.assertEqual(data["summary"]["honeypots_up"], 6)
        self.assertFalse(data["stale"])
        self.assertIn("age_seconds", data)
        self.assertEqual(headers["cache-control"], "no-store")

    def test_login_requires_json_and_rejects_bad_body(self):
        status, _, raw = self.request("POST", "/api/login", None, {"Content-Type": "text/plain"})
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(raw)["error"], "invalid_request")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("POST", "/api/login", body=b"{bad json", headers={"Content-Type": "application/json"})
        response = conn.getresponse()
        self.assertEqual(response.status, 400)
        response.read()
        conn.close()

    def test_static_index_js_and_traversal(self):
        status, headers, raw = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"ArtexPot Admin", raw)
        self.assertTrue(headers["content-type"].startswith("text/html"))
        status, _, raw = self.request("GET", "/static/app.js")
        self.assertEqual(status, 200)
        self.assertEqual(raw, b"/* test */")
        status, _, _ = self.request("GET", "/static/../app.py")
        self.assertEqual(status, 404)
        status, _, _ = self.request("GET", "/static/%2e%2e/%2e%2e/app.py")
        self.assertEqual(status, 404)
        status, _, _ = self.request("GET", "/does-not-exist")
        self.assertEqual(status, 404)

    def test_stale_and_missing_snapshot(self):
        self.write_snapshot(generated_epoch=time.time() - 120)
        _, _, _, cookie = self.login()
        status, _, raw = self.request("GET", "/api/snapshot", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["stale"])
        (self.data / "snapshot.json").unlink()
        status, _, raw = self.request("GET", "/api/snapshot", headers={"Cookie": cookie})
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(raw)["error"], "collector_unavailable")

    def test_logout_clears_cookie(self):
        _, _, _, cookie = self.login()
        status, headers, raw = self.request("POST", "/api/logout", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertIn("Max-Age=0", headers["set-cookie"])
        self.assertTrue(json.loads(raw)["ok"])

    def test_unsupported_method(self):
        status, _, raw = self.request("DELETE", "/api/snapshot")
        self.assertEqual(status, 405)
        self.assertEqual(json.loads(raw)["error"], "method_not_allowed")


class ConfigAndLimiterTests(unittest.TestCase):
    def test_config_validation(self):
        with self.assertRaises(ValueError):
            app.Config({"ADMIN_SESSION_SECRET": "x" * 64, "ADMIN_PASSWORD_HASH": "", "ADMIN_TLS": "off"}).validate()
        with self.assertRaises(ValueError):
            app.Config({"ADMIN_SESSION_SECRET": "short", "ADMIN_PASSWORD_HASH": "h", "ADMIN_TLS": "off"}).validate()
        with self.assertRaises(ValueError):
            app.Config({"ADMIN_SESSION_SECRET": "x" * 64, "ADMIN_PASSWORD_HASH": "h", "ADMIN_TLS": "on",
                        "ADMIN_CERT": "/no/such/cert", "ADMIN_KEY": "/no/such/key"}).validate()

    def test_limiter_lockout_and_reset(self):
        limiter = app.LoginLimiter(max_failures=3, lockout=60, global_max=100, global_window=900)
        for offset in range(3):
            limiter.fail("8.8.8.8", now=1000 + offset)
        self.assertEqual(limiter.retry_after("8.8.8.8", now=1002), 58)
        self.assertEqual(limiter.retry_after("8.8.8.8", now=1063), 0)
        limiter.success("8.8.8.8")
        self.assertEqual(limiter.retry_after("8.8.8.8", now=1063), 0)

    def test_limiter_global_cap(self):
        limiter = app.LoginLimiter(max_failures=10, lockout=300, global_max=3, global_window=900)
        for index in range(3):
            limiter.fail("198.18.0.%d" % (index + 1), now=2000 + index)
        self.assertGreater(limiter.retry_after("203.0.113.5", now=2002), 0)
        self.assertEqual(limiter.retry_after("203.0.113.5", now=2903), 0)


if __name__ == "__main__":
    unittest.main()
