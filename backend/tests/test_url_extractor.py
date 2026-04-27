"""
Unit tests for the URL feature extractor.
These run without any LLM calls — pure deterministic logic.
"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from agents.extractors.url_extractor import extract_url_features


class TestSSL:
    def test_https_has_ssl(self):
        r = extract_url_features("https://paypal.com/login")
        assert r["has_ssl"] is True

    def test_http_no_ssl(self):
        r = extract_url_features("http://paypal.com/login")
        assert r["has_ssl"] is False
        assert any("SSL" in f for f in r["red_flags"])


class TestTyposquatting:
    def test_paypal_lookalike(self):
        r = extract_url_features("http://paypa1.com/login")
        assert r["typosquatting_brand"] == "PayPal"
        assert any("lookalike" in f.lower() for f in r["red_flags"])

    def test_legitimate_paypal(self):
        r = extract_url_features("https://paypal.com/signin")
        assert r["typosquatting_brand"] is None

    def test_amazon_lookalike(self):
        r = extract_url_features("http://amazoon.com/deals")
        assert r["typosquatting_brand"] == "Amazon"

    def test_brand_in_subdomain(self):
        r = extract_url_features("http://paypal.scamsite.com/login")
        assert r["brand_in_subdomain"] == "PayPal" or r["typosquatting_brand"] is not None


class TestSuspiciousTLD:
    def test_xyz_tld_flagged(self):
        r = extract_url_features("http://login-secure.xyz/verify")
        assert r["suspicious_tld"] is True
        assert any(".xyz" in f for f in r["red_flags"])

    def test_tk_tld_flagged(self):
        r = extract_url_features("http://paypal-verify.tk")
        assert r["suspicious_tld"] is True

    def test_com_not_flagged(self):
        r = extract_url_features("https://google.com")
        assert r["suspicious_tld"] is False


class TestIPHost:
    def test_ip_address_flagged(self):
        r = extract_url_features("http://192.168.1.100/login")
        assert r["is_ip_host"] is True
        assert any("IP address" in f for f in r["red_flags"])

    def test_domain_not_ip(self):
        r = extract_url_features("https://example.com")
        assert r["is_ip_host"] is False


class TestURLShortener:
    def test_bitly_flagged(self):
        r = extract_url_features("https://bit.ly/abc123")
        assert r["is_url_shortener"] is True
        assert any("shortener" in f.lower() for f in r["red_flags"])

    def test_normal_url_not_shortener(self):
        r = extract_url_features("https://example.com/very/long/path")
        assert r["is_url_shortener"] is False


class TestCredentialPaths:
    def test_login_path_flagged(self):
        r = extract_url_features("http://evil.com/login")
        assert "login" in r["credential_path_keywords"]

    def test_verify_path_flagged(self):
        r = extract_url_features("http://evil.com/account/verify")
        assert any(k in r["credential_path_keywords"] for k in ["verify", "account"])

    def test_clean_path_not_flagged(self):
        r = extract_url_features("https://news.bbc.com/articles/today")
        assert r["credential_path_keywords"] == []


class TestAtSymbolTrick:
    def test_at_symbol_flagged(self):
        r = extract_url_features("http://paypal.com@evil.com/path")
        assert r["has_at_symbol"] is True
        assert any("@" in f for f in r["red_flags"])


class TestObfuscation:
    def test_encoded_chars_flagged(self):
        r = extract_url_features("http://evil.com/%70%61%79%70%61%6c")
        assert r["has_obfuscation"] is True


class TestRedFlagCount:
    def test_clean_url_minimal_flags(self):
        r = extract_url_features("https://google.com")
        assert len(r["red_flags"]) == 0

    def test_highly_suspicious_url_many_flags(self):
        r = extract_url_features("http://paypa1.xyz/account/login/verify")
        # Should have: no SSL, typosquatting, suspicious TLD, credential path
        assert len(r["red_flags"]) >= 3
