"""
Unit tests for core/security.py — password hashing and JWT utilities.
No database or API key required.
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("ANTHROPIC_API_KEY", "dummy")
os.environ.setdefault("SECRET_KEY", "test_secret_key_32_chars_minimum!")

import pytest
import time
from datetime import datetime, timezone, timedelta

from core.security import hash_password, verify_password, create_access_token, decode_token


# ── Password hashing ──────────────────────────────────────────────────────────

class TestPasswordHashing:
    def test_hash_is_not_plaintext(self):
        hashed = hash_password("mysecret")
        assert hashed != "mysecret"

    def test_hash_has_bcrypt_prefix(self):
        hashed = hash_password("mysecret")
        assert hashed.startswith("$2b$") or hashed.startswith("$2a$")

    def test_verify_correct_password(self):
        hashed = hash_password("correct_password")
        assert verify_password("correct_password", hashed) is True

    def test_verify_wrong_password(self):
        hashed = hash_password("correct_password")
        assert verify_password("wrong_password", hashed) is False

    def test_same_password_different_hash(self):
        """bcrypt generates unique salts — two hashes should differ."""
        h1 = hash_password("same_password")
        h2 = hash_password("same_password")
        assert h1 != h2

    def test_verify_empty_string(self):
        hashed = hash_password("nonempty")
        assert verify_password("", hashed) is False

    def test_hash_long_password(self):
        long_pw = "a" * 200
        hashed = hash_password(long_pw)
        assert verify_password(long_pw, hashed) is True


# ── JWT tokens ────────────────────────────────────────────────────────────────

class TestJWT:
    def test_create_and_decode_token(self):
        token = create_access_token("user@example.com")
        subject = decode_token(token)
        assert subject == "user@example.com"

    def test_decode_returns_none_for_garbage(self):
        assert decode_token("not.a.token") is None

    def test_decode_returns_none_for_empty(self):
        assert decode_token("") is None

    def test_expired_token_returns_none(self):
        # Create token that expires immediately (expires_minutes=-1 means already expired)
        token = create_access_token("user@example.com", expires_minutes=-1)
        assert decode_token(token) is None

    def test_different_subjects_produce_different_tokens(self):
        t1 = create_access_token("alice@example.com")
        t2 = create_access_token("bob@example.com")
        assert t1 != t2

    def test_token_is_string(self):
        token = create_access_token("someone@example.com")
        assert isinstance(token, str)
        assert len(token) > 20

    def test_token_with_custom_expiry(self):
        token = create_access_token("user@example.com", expires_minutes=60)
        subject = decode_token(token)
        assert subject == "user@example.com"

    def test_tampered_token_returns_none(self):
        token = create_access_token("user@example.com")
        tampered = token[:-5] + "XXXXX"
        assert decode_token(tampered) is None
