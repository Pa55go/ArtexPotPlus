"""Authentication primitives for the ArtexPot admin console.

Passwords are stored as PBKDF2-HMAC-SHA256 digests. Session cookies are
stateless HMAC-SHA256 tokens signed with ADMIN_SESSION_SECRET, so a console
restart only invalidates sessions when the secret changes.

This module uses only the Python standard library and can also be run as a
small CLI to generate deployment secrets:

    printf '%s' "$PASSWORD" | python3 admin/auth.py hash
    python3 admin/auth.py gen-secret
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import secrets
import sys
import time

ALGO = "pbkdf2_sha256"
DEFAULT_ITERATIONS = 600_000
SESSION_TTL = 8 * 3600
COOKIE_NAME = "artexpot_admin"


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def hash_password(password: str, iterations: int = DEFAULT_ITERATIONS, salt: bytes | None = None) -> str:
    """Return ``pbkdf2_sha256:iterations:salt:digest`` for a password."""
    if not isinstance(password, str) or not password:
        raise ValueError("password must be a non-empty string")
    if not isinstance(iterations, int) or iterations < 10_000 or iterations > 10_000_000:
        raise ValueError("iterations out of range")
    salt = salt if salt is not None else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "%s:%d:%s:%s" % (ALGO, iterations, _b64e(salt), _b64e(digest))


def verify_password(password: str, stored: str) -> bool:
    """Constant-time password check. Never raises on malformed stored values."""
    if not isinstance(password, str) or not isinstance(stored, str):
        return False
    parts = stored.split(":")
    if len(parts) != 4 or parts[0] != ALGO:
        return False
    try:
        iterations = int(parts[1])
        salt = _b64d(parts[2])
        expected = _b64d(parts[3])
    except (ValueError, TypeError):
        return False
    if iterations < 10_000 or iterations > 10_000_000 or len(salt) < 8 or len(expected) < 16:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


def generate_session_secret() -> str:
    """Return a fresh 256-bit secret for signing admin session cookies."""
    return secrets.token_hex(32)


def _session_signature(secret: str, payload_b64: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    return _b64e(digest)


def new_session_token(secret: str, username: str, ttl: int = SESSION_TTL, now: int | None = None) -> str:
    """Create a signed session token. ``ttl`` is in seconds."""
    if not secret:
        raise ValueError("session secret is required")
    issued = int(time.time() if now is None else now)
    payload = {
        "u": username,
        "iat": issued,
        "exp": issued + int(ttl),
        "jti": secrets.token_hex(8),
    }
    payload_b64 = _b64e(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    return payload_b64 + "." + _session_signature(secret, payload_b64)


def verify_session_token(secret: str, token: str, username: str | None = None, now: int | None = None) -> dict | None:
    """Return the token payload when valid, otherwise ``None``."""
    if not secret or not isinstance(token, str) or token.count(".") != 1:
        return None
    payload_b64, signature = token.split(".", 1)
    if not payload_b64 or not signature:
        return None
    expected = _session_signature(secret, payload_b64)
    if not hmac.compare_digest(expected, signature):
        return None
    try:
        payload = json.loads(_b64d(payload_b64))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    if username is not None and payload.get("u") != username:
        return None
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or int(time.time() if now is None else now) >= exp:
        return None
    return payload


def parse_cookie_header(header: str | None) -> dict[str, str]:
    """Parse the small subset of Cookie syntax used by the console."""
    cookies: dict[str, str] = {}
    if not header:
        return cookies
    for part in header.split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name and name not in cookies:
            cookies[name] = value
    return cookies


def build_cookie(value: str, max_age: int = SESSION_TTL, secure: bool = True) -> str:
    """Return a Set-Cookie header value for the session token."""
    attrs = ["%s=%s" % (COOKIE_NAME, value), "Path=/", "HttpOnly", "SameSite=Strict", "Max-Age=%d" % int(max_age)]
    if secure:
        attrs.append("Secure")
    return "; ".join(attrs)


def clear_cookie(secure: bool = True) -> str:
    attrs = ["%s=" % COOKIE_NAME, "Path=/", "HttpOnly", "SameSite=Strict", "Max-Age=0"]
    if secure:
        attrs.append("Secure")
    return "; ".join(attrs)


def _read_password(prompt: str = "Password: ") -> str:
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    value = sys.stdin.readline()
    return value.rstrip("\r\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("hash", help="read a password from stdin and print its PBKDF2 hash")
    sub.add_parser("gen-secret", help="print a fresh session-signing secret")
    args = parser.parse_args(argv)
    if args.command == "hash":
        password = _read_password()
        if not password:
            parser.error("empty password")
        print(hash_password(password))
        return 0
    if args.command == "gen-secret":
        print(generate_session_secret())
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
