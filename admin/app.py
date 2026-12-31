#!/usr/bin/env python3
"""ArtexPot web management console.

Serves the static dashboard and a small authenticated JSON API. The web process
only reads the sanitized ``admin-data`` snapshot; it never receives C2 keys or
raw state volumes.
"""
from __future__ import annotations

import argparse
import hmac
import json
import logging
import os
import re
import socket
import ssl
import sys
import time
import urllib.parse
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import auth

CONSOLE_VERSION = "1.0.0"
log = logging.getLogger("artexpot.admin")
MAX_CONTROL_RESPONSE = 2 * 1024 * 1024
MAX_TERMINAL_COMMAND = 8192
MAX_TERMINAL_CWD = 1024
MAX_TERMINAL_TIMEOUT = 120
SID_RE = re.compile(r"[0-9a-f]{32}")
SHELL_ID_RE = re.compile(r"[A-Za-z0-9_.-]{1,128}")
SHELL_TRANSCRIPT_RE = re.compile(r"shell-transcripts/[A-Za-z0-9_.-]{1,160}\.log")


class ControlUnavailable(RuntimeError):
    """The privileged admin-control Unix socket could not be reached."""


def control_request(socket_path: str, token: str, payload: dict, timeout: float) -> dict:
    """Send one newline-delimited JSON request over the shared Unix socket."""
    if not socket_path or not token:
        raise ControlUnavailable("terminal control is not configured")
    family = getattr(socket, "AF_UNIX", None)
    if family is None:
        raise ControlUnavailable("Unix-domain sockets are not available on this platform")
    request = dict(payload)
    request["token"] = token
    encoded = json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    try:
        with socket.socket(family, socket.SOCK_STREAM) as client:
            client.settimeout(timeout)
            client.connect(socket_path)
            client.sendall(encoded)
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = client.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > MAX_CONTROL_RESPONSE:
                    raise ControlUnavailable("control response is too large")
                if b"\n" in chunk:
                    break
    except (OSError, TimeoutError) as exc:
        raise ControlUnavailable("terminal control socket unavailable: %s" % exc) from exc
    raw = b"".join(chunks).split(b"\n", 1)[0]
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ControlUnavailable("terminal control returned invalid JSON") from exc
    if not isinstance(value, dict):
        raise ControlUnavailable("terminal control returned an invalid response")
    return value

MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
    ".txt": "text/plain; charset=utf-8",
}


def parse_bool(value, default: bool = False) -> bool:
    if value is None:
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "on")


class Config:
    def __init__(self, env: dict | None = None):
        env = os.environ if env is None else env
        self.username = env.get("ADMIN_USERNAME", "admin")
        self.password_hash = env.get("ADMIN_PASSWORD_HASH", "")
        self.session_secret = env.get("ADMIN_SESSION_SECRET", "")
        self.tls = parse_bool(env.get("ADMIN_TLS"), default=True)
        self.cert = env.get("ADMIN_CERT", "/certs/fullchain.pem")
        self.key = env.get("ADMIN_KEY", "/certs/privkey.pem")
        self.bind = env.get("ADMIN_BIND", "0.0.0.0")
        self.port = int(env.get("ADMIN_PORT", "8443"))
        self.data_dir = env.get("ADMIN_DATA_DIR", "/data")
        self.static_dir = env.get("ADMIN_STATIC_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "static"))
        self.snapshot_max_age = max(5, int(env.get("ADMIN_SNAPSHOT_MAX_AGE", "30")))
        self.session_ttl = max(300, int(env.get("ADMIN_SESSION_TTL", str(auth.SESSION_TTL))))
        self.login_max_failures = max(1, int(env.get("ADMIN_LOGIN_MAX_FAILURES", "5")))
        self.login_lockout = max(10, int(env.get("ADMIN_LOGIN_LOCKOUT", "300")))
        self.login_global_max = max(10, int(env.get("ADMIN_LOGIN_GLOBAL_MAX", "100")))
        self.login_global_window = max(60, int(env.get("ADMIN_LOGIN_GLOBAL_WINDOW", "900")))
        self.control_socket = env.get("ADMIN_CONTROL_SOCKET", "/run/admin-control/control.sock")
        self.control_token = (env.get("ADMIN_CONTROL_TOKEN") or "").strip()
        self.max_login_body = 4096

    def validate(self) -> None:
        if not self.username:
            raise ValueError("ADMIN_USERNAME must not be empty")
        if not self.password_hash:
            raise ValueError("ADMIN_PASSWORD_HASH is required")
        if len(self.session_secret) < 32:
            raise ValueError("ADMIN_SESSION_SECRET must be at least 32 characters")
        if self.control_token and len(self.control_token) < 32:
            raise ValueError("ADMIN_CONTROL_TOKEN must be at least 32 characters")
        if self.tls:
            for label, path in (("ADMIN_CERT", self.cert), ("ADMIN_KEY", self.key)):
                if not os.path.isfile(path):
                    raise ValueError("%s is missing: %s" % (label, path))


class LoginLimiter:
    """Per-IP and global in-memory login throttling."""

    def __init__(self, max_failures: int = 5, lockout: int = 300, global_max: int = 100, global_window: int = 900):
        self.max_failures = max_failures
        self.lockout = lockout
        self.global_max = global_max
        self.global_window = global_window
        self.failures: dict[str, deque] = defaultdict(deque)
        self.global_failures: deque = deque()

    @staticmethod
    def _prune(queue: deque, window: int, now: float) -> None:
        while queue and now - queue[0] >= window:
            queue.popleft()

    def retry_after(self, ip: str, now: float | None = None) -> int:
        now = time.time() if now is None else now
        queue = self.failures.get(ip)
        if queue:
            self._prune(queue, self.lockout, now)
            if len(queue) >= self.max_failures:
                return max(1, int(queue[0] + self.lockout - now))
        self._prune(self.global_failures, self.global_window, now)
        if len(self.global_failures) >= self.global_max:
            return max(1, int(self.global_failures[0] + self.global_window - now))
        return 0

    def fail(self, ip: str, now: float | None = None) -> None:
        now = time.time() if now is None else now
        queue = self.failures[ip]
        queue.append(now)
        self._prune(queue, self.lockout, now)
        self.global_failures.append(now)
        self._prune(self.global_failures, self.global_window, now)
        if len(self.failures) > 2048:
            for key in list(self.failures)[:1024]:
                if key != ip:
                    self.failures.pop(key, None)

    def success(self, ip: str) -> None:
        self.failures.pop(ip, None)


def security_headers() -> dict[str, str]:
    return {
        "Content-Security-Policy": (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        ),
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
    }


class AdminHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, config: Config, handler=None):
        self.config = config
        self.limiter = LoginLimiter(config.login_max_failures, config.login_lockout,
                                    config.login_global_max, config.login_global_window)
        super().__init__((config.bind, config.port), handler or AdminHandler)


class AdminHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ArtexPotAdmin/" + CONSOLE_VERSION
    sys_version = ""

    # ---- plumbing -----------------------------------------------------------------
    def log_message(self, fmt, *args):
        log.debug("%s %s", self.client_address[0], fmt % args)

    def _headers(self, *, content_type: str, length: int, cache: str, extra: dict[str, str] | None = None) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", cache)
        for key, value in security_headers().items():
            self.send_header(key, value)
        for key, value in (extra or {}).items():
            self.send_header(key, value)

    def _respond(self, status: int, body: bytes = b"", *, content_type: str = "text/plain; charset=utf-8",
                 cache: str = "no-store", extra: dict[str, str] | None = None) -> None:
        try:
            self.send_response(status)
            self._headers(content_type=content_type, length=len(body), cache=cache, extra=extra)
            self.end_headers()
            if self.command != "HEAD" and body:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, status: int, value, *, extra: dict[str, str] | None = None) -> None:
        payload = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._respond(status, payload, content_type="application/json; charset=utf-8", extra=extra)

    def _error(self, status: int, code: str, message: str = "") -> None:
        self._json(status, {"error": code, "message": message or code})

    def _current_session(self):
        cookies = auth.parse_cookie_header(self.headers.get("Cookie"))
        token = cookies.get(auth.COOKIE_NAME)
        if not token:
            return None
        return auth.verify_session_token(self.server.config.session_secret, token, username=self.server.config.username)

    def _require_session(self):
        session = self._current_session()
        if session is None:
            self._error(401, "authentication_required")
            return None
        return session

    def _require_same_origin(self):
        """Reject state-changing requests that do not originate from this console."""
        host = (self.headers.get("Host") or "").strip().lower()
        scheme = "https" if self.server.config.tls else "http"
        expected = "%s://%s" % (scheme, host)
        origin = (self.headers.get("Origin") or "").strip().lower()
        if not origin:
            referer = (self.headers.get("Referer") or "").strip()
            parts = urllib.parse.urlsplit(referer)
            if parts.scheme and parts.netloc:
                origin = ("%s://%s" % (parts.scheme, parts.netloc)).lower()
        if not host or not origin or not hmac.compare_digest(origin, expected):
            self._error(403, "cross_origin_forbidden")
            return False
        return True

    def _control_call(self, payload: dict, timeout: float) -> dict:
        config = self.server.config
        if not config.control_token:
            raise ControlUnavailable("terminal control is disabled")
        return control_request(config.control_socket, config.control_token, payload, timeout)

    def _control_sessions(self):
        config = self.server.config
        if not config.control_token:
            self._json(200, {"enabled": False, "sessions": [], "message": "ADMIN_CONTROL_TOKEN is not configured"})
            return
        try:
            reply = self._control_call({"op": "sessions"}, timeout=10)
        except ControlUnavailable as exc:
            log.warning("control sessions unavailable: %s", exc)
            self._error(503, "control_unavailable", str(exc))
            return
        if not reply.get("ok"):
            self._error(503, "control_unavailable", str(reply.get("message") or reply.get("error") or "control error"))
            return
        snapshot_sessions: dict[str, dict] = {}
        try:
            snapshot = self._snapshot()
            snapshot_sessions = {item.get("id"): item for item in snapshot.get("sessions", []) if isinstance(item, dict)}
        except (FileNotFoundError, RuntimeError):
            pass
        sessions = []
        for item in reply.get("sessions") or []:
            if not isinstance(item, dict):
                continue
            known = snapshot_sessions.get(item.get("sid")) or {}
            node = None
            for event in known.get("timeline") or []:
                if event.get("event") == "implant_hi" and event.get("node"):
                    node = event.get("node")
            enriched = dict(item)
            enriched["node"] = node
            enriched["scope"] = known.get("scope")
            enriched["cmdline"] = known.get("cmdline") or item.get("cmdline")
            enriched["chain"] = known.get("chain")
            sessions.append(enriched)
        self._json(200, {"enabled": True, "sessions": sessions, "now": reply.get("now")})

    def _c2_exec(self):
        session = self._require_session()
        if session is None:
            return
        if not self._require_same_origin():
            return
        config = self.server.config
        if not config.control_token:
            self._error(503, "control_unavailable", "web terminal is disabled")
            return
        try:
            body = self._read_json(16384)
        except ValueError as exc:
            self._error(400, "invalid_request", str(exc))
            return
        sid = body.get("sid")
        command = body.get("command")
        cwd = body.get("cwd") or ""
        timeout = body.get("timeout", 30)
        if not isinstance(sid, str) or not SID_RE.fullmatch(sid):
            self._error(400, "invalid_request", "sid must be a 32-character C2 session id")
            return
        if not isinstance(command, str) or not command.strip():
            self._error(400, "invalid_request", "command is required")
            return
        if "\x00" in command or len(command.encode("utf-8")) > MAX_TERMINAL_COMMAND:
            self._error(400, "invalid_request", "command is empty, contains a NUL byte, or is too long")
            return
        if (not isinstance(cwd, str) or "\x00" in cwd or "\n" in cwd
                or len(cwd.encode("utf-8")) > MAX_TERMINAL_CWD or (cwd and not cwd.startswith("/"))):
            self._error(400, "invalid_request", "cwd must be an absolute path and at most %d bytes" % MAX_TERMINAL_CWD)
            return
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= MAX_TERMINAL_TIMEOUT:
            self._error(400, "invalid_request", "timeout must be an integer between 1 and %d" % MAX_TERMINAL_TIMEOUT)
            return
        user = str(session.get("u") or config.username)
        try:
            reply = self._control_call({
                "op": "exec", "sid": sid, "command": command, "cwd": cwd, "timeout": timeout, "user": user,
            }, timeout=timeout + 25)
        except ControlUnavailable as exc:
            log.warning("control exec unavailable: %s", exc)
            self._error(503, "control_unavailable", str(exc))
            return
        if not reply.get("ok"):
            code = str(reply.get("error") or "control_error")
            message = str(reply.get("message") or code)
            status = {
                "invalid_request": 400,
                "session_not_found": 409,
                "session_ended": 409,
                "session_ending": 409,
                "session_inactive": 409,
                "busy": 429,
                "timeout": 504,
                "task_rejected": 502,
                "task_failed": 502,
                "state_unavailable": 503,
                "unauthorized": 503,
            }.get(code, 502)
            extra = {"Retry-After": "2"} if status == 429 else None
            self._json(status, {"error": code, "message": message}, extra=extra)
            return
        log.info("web terminal command queued by %s for session %s (task %s, %d command bytes)",
                 user, sid, reply.get("id"), len(command.encode("utf-8")))
        self._json(200, {
            "ok": True, "sid": reply.get("sid"), "canary": reply.get("canary"), "id": reply.get("id"),
            "output": reply.get("output") or "", "cwd": reply.get("cwd") or cwd, "rc": reply.get("rc"),
            "timed_out": bool(reply.get("timed_out")), "truncated": bool(reply.get("truncated")),
            "duration": reply.get("duration"),
        })

    def _c2_terminate(self):
        session = self._require_session()
        if session is None:
            return
        if not self._require_same_origin():
            return
        config = self.server.config
        if not config.control_token:
            self._error(503, "control_unavailable", "web terminal is disabled")
            return
        try:
            body = self._read_json(4096)
        except ValueError as exc:
            self._error(400, "invalid_request", str(exc))
            return
        sid = body.get("sid")
        if not isinstance(sid, str) or not SID_RE.fullmatch(sid):
            self._error(400, "invalid_request", "sid must be a 32-character C2 session id")
            return
        user = str(session.get("u") or config.username)
        try:
            reply = self._control_call({"op": "terminate", "sid": sid, "user": user}, timeout=15)
        except ControlUnavailable as exc:
            log.warning("control terminate unavailable: %s", exc)
            self._error(503, "control_unavailable", str(exc))
            return
        if not reply.get("ok"):
            code = str(reply.get("error") or "terminate_failed")
            message = str(reply.get("message") or code)
            status = {
                "invalid_request": 400,
                "session_not_found": 404,
                "ambiguous_session": 409,
                "session_unreadable": 409,
                "state_unavailable": 503,
                "unauthorized": 503,
            }.get(code, 502)
            self._json(status, {"error": code, "message": message})
            return
        log.info("web terminal session termination requested by %s for %s", user, reply.get("sid") or sid)
        self._json(200, {
            "ok": True, "sid": reply.get("sid") or sid, "canary": reply.get("canary"),
            "terminated_at": reply.get("terminated_at"), "already": bool(reply.get("already")),
        })

    def _shell_transcript(self, sid: str, download: bool):
        try:
            snapshot = self._snapshot()
        except FileNotFoundError:
            self._error(503, "collector_unavailable")
            return
        except RuntimeError:
            self._error(503, "snapshot_unreadable")
            return
        shell = next((item for item in snapshot.get("shell_sessions") or []
                      if isinstance(item, dict) and item.get("id") == sid), None)
        relative = shell.get("transcript_file") if shell else None
        if not shell or not isinstance(relative, str) or not SHELL_TRANSCRIPT_RE.fullmatch(relative):
            self._error(404, "transcript_not_found")
            return
        root = os.path.realpath(os.path.join(self.server.config.data_dir, "shell-transcripts"))
        candidate = os.path.realpath(os.path.join(self.server.config.data_dir, relative))
        if not candidate.startswith(root + os.sep) or not os.path.isfile(candidate):
            self._error(404, "transcript_not_found")
            return
        try:
            with open(candidate, "rb") as handle:
                data = handle.read()
        except OSError:
            self._error(404, "transcript_not_found")
            return
        headers = None
        if download:
            headers = {"Content-Disposition": 'attachment; filename="%s.log"' % sid}
        self._respond(200, data, content_type="text/plain; charset=utf-8", cache="no-store", extra=headers)

    def _read_json(self, max_bytes: int):
        content_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise ValueError("Content-Type must be application/json")
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            raise ValueError("Content-Length is required")
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise ValueError("invalid Content-Length") from exc
        if length <= 0 or length > max_bytes:
            raise ValueError("invalid request body size")
        raw = self.rfile.read(length)
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ValueError("request body is not valid JSON") from exc
        if not isinstance(value, dict):
            raise ValueError("request body must be a JSON object")
        return value

    def _snapshot(self):
        path = os.path.join(self.server.config.data_dir, "snapshot.json")
        try:
            with open(path, encoding="utf-8") as handle:
                snapshot = json.load(handle)
        except FileNotFoundError as exc:
            raise FileNotFoundError("collector snapshot not available yet") from exc
        except (OSError, ValueError) as exc:
            raise RuntimeError("collector snapshot is unreadable") from exc
        if not isinstance(snapshot, dict):
            raise RuntimeError("collector snapshot has an invalid shape")
        now = time.time()
        generated_epoch = snapshot.get("generated_epoch")
        if not isinstance(generated_epoch, (int, float)):
            try:
                generated_epoch = os.path.getmtime(path)
            except OSError:
                generated_epoch = 0
        age = max(0.0, now - float(generated_epoch))
        snapshot["served_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
        snapshot["age_seconds"] = round(age, 1)
        snapshot["stale"] = age > self.server.config.snapshot_max_age
        return snapshot

    def _serve_file(self, path: str, cache: str = "no-cache") -> None:
        try:
            with open(path, "rb") as handle:
                body = handle.read()
        except OSError:
            self._error(404, "not_found")
            return
        content_type = MIME_TYPES.get(os.path.splitext(path)[1].lower(), "application/octet-stream")
        self._respond(200, body, content_type=content_type, cache=cache)

    def _serve_static(self, url_path: str) -> None:
        root = os.path.realpath(self.server.config.static_dir)
        relative = urllib.parse.unquote(url_path[len("/static/"):])
        if not relative or "\x00" in relative or "\\" in relative:
            self._error(404, "not_found")
            return
        candidate = os.path.realpath(os.path.join(root, relative))
        if not (candidate == root or candidate.startswith(root + os.sep)):
            self._error(404, "not_found")
            return
        if not os.path.isfile(candidate):
            self._error(404, "not_found")
            return
        self._serve_file(candidate)

    # ---- methods ------------------------------------------------------------------
    def do_HEAD(self):
        self._handle_get()

    def do_GET(self):
        self._handle_get()

    def do_POST(self):
        try:
            self._handle_post()
        except Exception:  # noqa: BLE001
            log.exception("POST handler failed")
            self._error(500, "internal_error")

    def do_PUT(self):
        self._error(405, "method_not_allowed")

    do_DELETE = do_PATCH = do_OPTIONS = do_PUT

    def _handle_get(self):
        try:
            path = urllib.parse.urlsplit(self.path).path
            if path == "/healthz":
                self._json(200, {"ok": True, "service": "artexpot-admin", "version": CONSOLE_VERSION})
                return
            if path == "/api/me":
                session = self._current_session()
                self._json(200, {"authenticated": bool(session), "username": session.get("u") if session else None})
                return
            if path == "/api/snapshot":
                if self._require_session() is None:
                    return
                try:
                    snapshot = self._snapshot()
                except FileNotFoundError:
                    self._error(503, "collector_unavailable", "snapshot is not ready yet")
                    return
                except RuntimeError:
                    self._error(503, "snapshot_unreadable")
                    return
                self._json(200, snapshot)
                return
            if path == "/api/c2/sessions":
                if self._require_session() is None:
                    return
                self._control_sessions()
                return
            transcript_match = re.fullmatch(r"/api/shell-sessions/([^/]+)/transcript", path)
            if transcript_match:
                if self._require_session() is None:
                    return
                sid = urllib.parse.unquote(transcript_match.group(1))
                if not SHELL_ID_RE.fullmatch(sid):
                    self._error(404, "transcript_not_found")
                    return
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                self._shell_transcript(sid, "1" in query.get("download", []))
                return
            if path in ("/", "/login"):
                self._serve_file(os.path.join(self.server.config.static_dir, "index.html"))
                return
            if path == "/favicon.svg":
                self._serve_file(os.path.join(self.server.config.static_dir, "favicon.svg"))
                return
            if path == "/favicon.ico":
                self._serve_file(os.path.join(self.server.config.static_dir, "favicon.ico"))
                return
            if path.startswith("/static/"):
                self._serve_static(path)
                return
            if path.startswith("/api/"):
                self._error(404, "not_found")
                return
            self._error(404, "not_found")
        except Exception:  # noqa: BLE001
            log.exception("GET handler failed")
            self._error(500, "internal_error")

    def _handle_post(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/api/login":
            self._login()
            return
        if path == "/api/logout":
            secure = self.server.config.tls
            self._json(200, {"ok": True}, extra={"Set-Cookie": auth.clear_cookie(secure=secure)})
            return
        if path == "/api/c2/exec":
            self._c2_exec()
            return
        if path == "/api/c2/terminate":
            self._c2_terminate()
            return
        self._error(404, "not_found")

    def _login(self):
        config = self.server.config
        ip = self.client_address[0]
        retry_after = self.server.limiter.retry_after(ip)
        if retry_after:
            log.warning("login throttled for %s (%ss remaining)", ip, retry_after)
            self._json(429, {"error": "too_many_attempts", "message": "too many failed login attempts"},
                       extra={"Retry-After": str(retry_after)})
            return
        try:
            body = self._read_json(config.max_login_body)
        except ValueError as exc:
            self._error(400, "invalid_request", str(exc))
            return
        username = body.get("username")
        password = body.get("password")
        if not isinstance(username, str) or not isinstance(password, str) or len(username) > 200 or len(password) > 1024:
            self._error(400, "invalid_request", "username and password are required")
            return
        password_ok = auth.verify_password(password, config.password_hash)
        username_ok = hmac.compare_digest(username.encode("utf-8"), config.username.encode("utf-8"))
        if not (password_ok and username_ok):
            self.server.limiter.fail(ip)
            log.warning("login failed from %s", ip)
            self._error(401, "invalid_credentials", "invalid username or password")
            return
        self.server.limiter.success(ip)
        token = auth.new_session_token(config.session_secret, config.username, ttl=config.session_ttl)
        log.info("login succeeded from %s", ip)
        self._json(200, {"ok": True, "username": config.username},
                   extra={"Set-Cookie": auth.build_cookie(token, max_age=config.session_ttl, secure=config.tls)})


def make_server(config: Config) -> AdminHTTPServer:
    config.validate()
    server = AdminHTTPServer(config)
    if config.tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile=config.cert, keyfile=config.key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="validate configuration and exit")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    config = Config()
    try:
        config.validate()
    except ValueError as exc:
        log.error("invalid configuration: %s", exc)
        return 2
    if args.check:
        print("configuration OK")
        return 0
    server = make_server(config)
    scheme = "https" if config.tls else "http"
    log.info("ArtexPot admin console %s listening on %s://%s:%d (static=%s, data=%s)",
             CONSOLE_VERSION, scheme, config.bind, server.server_address[1], config.static_dir, config.data_dir)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
