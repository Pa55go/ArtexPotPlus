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
import ssl
import sys
import time
import urllib.parse
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import auth

CONSOLE_VERSION = "1.0.0"
log = logging.getLogger("artexpot.admin")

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
        self.max_login_body = 4096

    def validate(self) -> None:
        if not self.username:
            raise ValueError("ADMIN_USERNAME must not be empty")
        if not self.password_hash:
            raise ValueError("ADMIN_PASSWORD_HASH is required")
        if len(self.session_secret) < 32:
            raise ValueError("ADMIN_SESSION_SECRET must be at least 32 characters")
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
