"""Unit tests for admin/auth.py (stdlib unittest only)."""
from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import auth  # noqa: E402


class PasswordTests(unittest.TestCase):
    def test_hash_and_verify(self):
        encoded = auth.hash_password("correct horse battery staple", iterations=10_000)
        self.assertTrue(encoded.startswith("pbkdf2_sha256:10000:"))
        self.assertTrue(auth.verify_password("correct horse battery staple", encoded))
        self.assertFalse(auth.verify_password("wrong password", encoded))

    def test_salt_makes_hashes_different(self):
        first = auth.hash_password("same-password", iterations=10_000)
        second = auth.hash_password("same-password", iterations=10_000)
        self.assertNotEqual(first, second)
        self.assertTrue(auth.verify_password("same-password", first))
        self.assertTrue(auth.verify_password("same-password", second))

    def test_malformed_hash_is_rejected(self):
        for value in ("", "nope", "pbkdf2_sha256:abc:x:y", "pbkdf2_sha256:10000:!!!:!!!",
                      "pbkdf2_sha256:1:c2FsdA:YQ", "md5:10000:c2FsdA:YQ"):
            self.assertFalse(auth.verify_password("x", value))

    def test_empty_password_rejected(self):
        with self.assertRaises(ValueError):
            auth.hash_password("")


class SessionTests(unittest.TestCase):
    SECRET = "a" * 64

    def test_roundtrip(self):
        token = auth.new_session_token(self.SECRET, "admin", ttl=60, now=1000)
        payload = auth.verify_session_token(self.SECRET, token, username="admin", now=1001)
        self.assertIsNotNone(payload)
        self.assertEqual(payload["u"], "admin")
        self.assertEqual(payload["exp"], 1060)
        self.assertNotEqual(payload["jti"], "")

    def test_expired_token(self):
        token = auth.new_session_token(self.SECRET, "admin", ttl=60, now=1000)
        self.assertIsNone(auth.verify_session_token(self.SECRET, token, now=1060))
        self.assertIsNotNone(auth.verify_session_token(self.SECRET, token, now=1059))

    def test_tampered_or_wrong_user(self):
        token = auth.new_session_token(self.SECRET, "admin", ttl=60, now=1000)
        self.assertIsNone(auth.verify_session_token("b" * 64, token, now=1001))
        self.assertIsNone(auth.verify_session_token(self.SECRET, token + "x", now=1001))
        self.assertIsNone(auth.verify_session_token(self.SECRET, token, username="other", now=1001))
        self.assertIsNone(auth.verify_session_token(self.SECRET, "not-a-token", now=1001))

    def test_cookie_parsing_and_flags(self):
        header = auth.build_cookie("abc.def", max_age=3600, secure=True)
        self.assertIn("HttpOnly", header)
        self.assertIn("SameSite=Strict", header)
        self.assertIn("Secure", header)
        self.assertIn("Max-Age=3600", header)
        self.assertEqual(auth.parse_cookie_header("x=1; artexpot_admin=abc.def; x=2")["artexpot_admin"], "abc.def")
        self.assertIn("Max-Age=0", auth.clear_cookie(secure=False))
        self.assertNotIn("Secure", auth.clear_cookie(secure=False))


if __name__ == "__main__":
    unittest.main()
