"""
Unit tests for the Email feature extractor.
"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from agents.extractors.email_extractor import extract_email_features


PHISHING_EMAIL = """
From: PayPal Security <security@paypa1-alerts.xyz>

Dear Customer,

We have detected unusual activity on your PayPal account.
Your account will be suspended within 24 hours unless you verify immediately.

Kindly click the link below to confirm your identity:
http://paypa1-secure.xyz/account/verify

Please provide your credit card number and password to restore access.

Act now — this is your final notice.
"""

LEGITIMATE_EMAIL = """
From: GitHub <noreply@github.com>

Hi there,

Your pull request #42 has been merged into main.

View it at https://github.com/user/repo/pull/42

Thanks,
The GitHub Team
"""

PRIZE_SCAM_EMAIL = """
Congratulations! You have won a $1000 prize.
You were selected as our lucky winner this week.
Claim your reward now — limited time offer!
Click: http://bit.ly/claimprize123
"""


class TestSenderMismatch:
    def test_paypal_sender_mismatch_flagged(self):
        r = extract_email_features(PHISHING_EMAIL, "PayPal Security <security@paypa1-alerts.xyz>")
        assert r["sender_brand_mismatch"] == "PayPal"
        assert any("mismatch" in f.lower() or "display name" in f.lower() for f in r["red_flags"])

    def test_legitimate_sender_no_mismatch(self):
        r = extract_email_features(LEGITIMATE_EMAIL, "GitHub <noreply@github.com>")
        assert r["sender_brand_mismatch"] is None


class TestUrgencyDetection:
    def test_urgency_detected(self):
        r = extract_email_features(PHISHING_EMAIL)
        assert len(r["urgency_phrases"]) > 0
        assert any("urgency" in f.lower() for f in r["red_flags"])

    def test_no_urgency_in_legit(self):
        r = extract_email_features(LEGITIMATE_EMAIL)
        assert len(r["urgency_phrases"]) == 0


class TestCredentialRequest:
    def test_credential_request_detected(self):
        r = extract_email_features(PHISHING_EMAIL)
        assert r["has_credential_request"] is True

    def test_no_credential_request_in_legit(self):
        r = extract_email_features(LEGITIMATE_EMAIL)
        assert r["has_credential_request"] is False


class TestEmbeddedURLs:
    def test_urls_extracted(self):
        r = extract_email_features(PHISHING_EMAIL)
        assert len(r["embedded_urls"]) >= 1
        assert any("paypa1" in u for u in r["embedded_urls"])

    def test_url_flags_propagated(self):
        r = extract_email_features(PHISHING_EMAIL)
        # URL extractor should flag the embedded phishing link
        assert len(r["red_flags"]) > 0


class TestPrizeScam:
    def test_prize_claim_detected(self):
        r = extract_email_features(PRIZE_SCAM_EMAIL)
        assert r["has_free_money_claim"] is True
        assert any("prize" in f.lower() or "lottery" in f.lower() for f in r["red_flags"])


class TestGrammarSignals:
    def test_kindly_flagged(self):
        r = extract_email_features("Kindly click the link to verify your account.")
        assert r["grammar_error_signals"] is True
