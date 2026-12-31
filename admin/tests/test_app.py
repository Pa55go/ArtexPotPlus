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
from unittest import mock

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
        self.before_start()
        self.write_snapshot()
        self.server = None
        self.thread = None
        self._start_server()

    def tearDown(self):
        self._stop_server()
        self.tmp.cleanup()

    def before_start(self):
        pass

    def write_snapshot(self, generated_epoch: float | None = None, **overrides):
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
        snapshot.update(overrides)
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

    def test_c2_control_is_disabled_without_token(self):
        _, _, _, cookie = self.login()
        status, _, raw = self.request("GET", "/api/c2/sessions", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(raw)["enabled"])
        status, _, raw = self.request("POST", "/api/c2/exec",
                                      {"sid": "a" * 32, "command": "id"},
                                      {"Cookie": cookie, "Origin": "http://127.0.0.1:%d" % self.port})
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(raw)["error"], "control_unavailable")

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
        with self.assertRaises(ValueError):
            app.Config({"ADMIN_SESSION_SECRET": "x" * 64, "ADMIN_PASSWORD_HASH": "h", "ADMIN_TLS": "off",
                        "ADMIN_CONTROL_TOKEN": "too-short"}).validate()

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


class TerminalAndTranscriptApiTests(ServerFixture):
    def before_start(self):
        self.env["ADMIN_CONTROL_TOKEN"] = "control-token-" + "x" * 48
        self.env["ADMIN_CONTROL_SOCKET"] = "/run/fake-control/control.sock"
        self.control_calls = []

    def _fake_control(self, socket_path, token, payload, timeout):
        self.control_calls.append({"socket": socket_path, "token": token, "payload": dict(payload), "timeout": timeout})
        if payload.get("op") == "sessions":
            return {"ok": True, "now": time.time(), "sessions": [{
                "sid": "a" * 32, "canary": "selftest-terminal", "src": "203.0.113.8", "user_agent": "agent/1",
                "started_at": time.time() - 30, "ends_at": time.time() + 900, "token": "tok", "pid": 42,
                "cmdline": "python3 -IB -", "remaining": 900,
            }]}
        if payload.get("op") == "exec":
            return {"ok": True, "sid": payload["sid"], "canary": "selftest-terminal", "id": "web-1",
                    "cwd": "/tmp", "output": "uid=0(root)\n", "rc": 0, "timed_out": False,
                    "truncated": False, "duration": 0.2}
        if payload.get("op") == "terminate":
            return {"ok": True, "sid": payload["sid"], "canary": "selftest-terminal",
                    "terminated_at": time.time(), "already": False}
        return {"ok": False, "error": "unknown_op"}

    def _post_exec(self, body, cookie, origin=None):
        headers = {"Cookie": cookie}
        if origin is not None:
            headers["Origin"] = origin
        return self.request("POST", "/api/c2/exec", body, headers)

    def test_c2_sessions_merges_snapshot_metadata(self):
        sid = "a" * 32
        self.write_snapshot(sessions=[{
            "id": sid, "canary": "selftest-terminal", "live": True, "scope": "external",
            "cmdline": "python3 -IB -", "chain": "bash <- sh",
            "timeline": [{"event": "implant_hi", "node": "agent-node"}],
        }])
        status, _, raw = self.request("GET", "/api/c2/sessions")
        self.assertEqual(status, 401)
        _, _, _, cookie = self.login()
        with mock.patch.object(app, "control_request", side_effect=self._fake_control):
            status, _, raw = self.request("GET", "/api/c2/sessions", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        data = json.loads(raw)
        self.assertTrue(data["enabled"])
        self.assertEqual(data["sessions"][0]["sid"], sid)
        self.assertEqual(data["sessions"][0]["node"], "agent-node")
        self.assertEqual(data["sessions"][0]["chain"], "bash <- sh")
        call = self.control_calls[-1]
        self.assertEqual(call["payload"]["op"], "sessions")
        self.assertEqual(call["socket"], "/run/fake-control/control.sock")
        self.assertEqual(call["token"], self.env["ADMIN_CONTROL_TOKEN"])

    def test_c2_exec_requires_auth_same_origin_and_valid_input(self):
        body = {"sid": "a" * 32, "command": "id; pwd", "cwd": "/tmp", "timeout": 10}
        status, _, raw = self.request("POST", "/api/c2/exec", body, {"Origin": "http://127.0.0.1:%d" % self.port})
        self.assertEqual(status, 401)
        _, _, _, cookie = self.login()
        status, _, raw = self._post_exec(body, cookie)
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(raw)["error"], "cross_origin_forbidden")
        status, _, raw = self._post_exec(body, cookie, origin="http://evil.example")
        self.assertEqual(status, 403)
        with mock.patch.object(app, "control_request", side_effect=self._fake_control):
            status, _, raw = self._post_exec(body, cookie, origin="http://127.0.0.1:%d" % self.port)
        self.assertEqual(status, 200)
        data = json.loads(raw)
        self.assertEqual(data["output"], "uid=0(root)\n")
        self.assertEqual(data["cwd"], "/tmp")
        self.assertEqual(data["rc"], 0)
        call = self.control_calls[-1]
        self.assertEqual(call["payload"]["op"], "exec")
        self.assertEqual(call["payload"]["sid"], "a" * 32)
        self.assertEqual(call["payload"]["command"], "id; pwd")
        self.assertEqual(call["payload"]["user"], "admin")
        self.assertEqual(call["timeout"], 35)
        for invalid in ({"sid": "short", "command": "id"},
                        {"sid": "a" * 32, "command": ""},
                        {"sid": "a" * 32, "command": "id\x00"},
                        {"sid": "a" * 32, "command": "id", "cwd": "relative"},
                        {"sid": "a" * 32, "command": "id", "timeout": 0},
                        {"sid": "a" * 32, "command": "id", "timeout": True}):
            with mock.patch.object(app, "control_request", side_effect=self._fake_control):
                status, _, raw = self._post_exec(invalid, cookie, origin="http://127.0.0.1:%d" % self.port)
            self.assertEqual(status, 400, (invalid, raw))

    def test_c2_exec_maps_live_session_errors(self):
        _, _, _, cookie = self.login()
        origin = "http://127.0.0.1:%d" % self.port
        body = {"sid": "a" * 32, "command": "id"}
        responses = [
            ({"ok": False, "error": "session_ended", "message": "ended"}, 409, "session_ended"),
            ({"ok": False, "error": "session_inactive", "message": "no recent activity"}, 409, "session_inactive"),
            ({"ok": False, "error": "busy", "message": "busy"}, 429, "busy"),
            ({"ok": False, "error": "timeout", "message": "no result"}, 504, "timeout"),
            ({"ok": False, "error": "task_rejected", "message": "expired"}, 502, "task_rejected"),
        ]
        for reply, expected_status, expected_error in responses:
            with self.subTest(error=expected_error):
                with mock.patch.object(app, "control_request", return_value=reply):
                    status, headers, raw = self._post_exec(body, cookie, origin=origin)
                self.assertEqual(status, expected_status)
                self.assertEqual(json.loads(raw)["error"], expected_error)
                if expected_status == 429:
                    self.assertEqual(headers.get("retry-after"), "2")

    def test_c2_terminate_requires_auth_origin_and_calls_control(self):
        sid = "a" * 32
        body = {"sid": sid}
        origin = "http://127.0.0.1:%d" % self.port
        status, _, _ = self.request("POST", "/api/c2/terminate", body, {"Origin": origin})
        self.assertEqual(status, 401)
        _, _, _, cookie = self.login()
        status, _, raw = self.request("POST", "/api/c2/terminate", body, {"Cookie": cookie})
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(raw)["error"], "cross_origin_forbidden")
        with mock.patch.object(app, "control_request", side_effect=self._fake_control):
            status, _, raw = self.request("POST", "/api/c2/terminate", body,
                                          {"Cookie": cookie, "Origin": origin})
        self.assertEqual(status, 200)
        data = json.loads(raw)
        self.assertTrue(data["ok"])
        self.assertEqual(data["sid"], sid)
        call = self.control_calls[-1]
        self.assertEqual(call["payload"]["op"], "terminate")
        self.assertEqual(call["payload"]["sid"], sid)
        self.assertEqual(call["payload"]["user"], "admin")
        with mock.patch.object(app, "control_request", side_effect=self._fake_control):
            status, _, raw = self.request("POST", "/api/c2/terminate", {"sid": "short"},
                                          {"Cookie": cookie, "Origin": origin})
        self.assertEqual(status, 400)
        with mock.patch.object(app, "control_request",
                               return_value={"ok": False, "error": "session_not_found", "message": "missing"}):
            status, _, raw = self.request("POST", "/api/c2/terminate", body,
                                          {"Cookie": cookie, "Origin": origin})
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(raw)["error"], "session_not_found")

    def test_shell_transcript_endpoint_serves_complete_log(self):
        sid = "20261231-120000-abcd"
        folder = self.data / "shell-transcripts"
        folder.mkdir()
        full = ("line %05d: uid=0(root)\n" % 1 + "x" * 24000 + "\nEND-OF-SHELL-LOG\n").encode("utf-8")
        (folder / (sid + ".log")).write_bytes(full)
        self.write_snapshot(shell_sessions=[{
            "id": sid, "peer": "203.0.113.9", "state": "auto-ran", "transcript": "line 00001: uid=0(root)\n",
            "transcript_truncated": True, "transcript_bytes": len(full),
            "transcript_file": "shell-transcripts/" + sid + ".log", "transcript_available": True,
        }])
        path = "/api/shell-sessions/%s/transcript" % sid
        status, _, _ = self.request("GET", path)
        self.assertEqual(status, 401)
        _, _, _, cookie = self.login()
        status, headers, raw = self.request("GET", path, headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertEqual(raw, full)
        self.assertTrue(headers["content-type"].startswith("text/plain"))
        self.assertEqual(headers["cache-control"], "no-store")
        status, headers, raw = self.request("GET", path + "?download=1", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertIn("attachment", headers.get("content-disposition", ""))
        self.assertEqual(raw, full)

    def test_shell_transcript_rejects_traversal_and_unknown_ids(self):
        _, _, _, cookie = self.login()
        for path in ("/api/shell-sessions/unknown/transcript",
                     "/api/shell-sessions/..%2F..%2Fsnapshot.json/transcript",
                     "/api/shell-sessions/20261231-120000-abcd/transcript"):
            status, _, raw = self.request("GET", path, headers={"Cookie": cookie})
            self.assertEqual(status, 404, path)
            self.assertEqual(json.loads(raw)["error"], "transcript_not_found")
        self.write_snapshot(shell_sessions=[{
            "id": "20261231-120000-abcd", "transcript_bytes": 10, "transcript_available": True,
            "transcript_file": "../snapshot.json",
        }])
        status, _, _ = self.request("GET", "/api/shell-sessions/20261231-120000-abcd/transcript",
                                    headers={"Cookie": cookie})
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
