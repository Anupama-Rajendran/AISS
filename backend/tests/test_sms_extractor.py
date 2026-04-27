"""
Unit tests for the SMS feature extractor.
"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from agents.extractors.sms_extractor import extract_sms_features


DELIVERY_SCAM_SMS = "USPS: Your package could not be delivered. Pay a $3.99 delivery fee: http://bit.ly/usps-redeliver"
PRIZE_SCAM_SMS = "Congratulations! You have won a £500 prize. Claim your reward now at http://win-prizes.xyz/claim"
OTP_THEFT_SMS = "Your bank security code is 847291. NEVER share your OTP with anyone, even bank staff."
LEGIT_SMS = "Your Amazon order #123-456 has shipped. Expected delivery: Tomorrow."
SHORT_LINK_SMS = "http://bit.ly/xyz99"


class TestDeliveryScam:
    def test_delivery_impersonation_flagged(self):
        r = extract_sms_features(DELIVERY_SCAM_SMS)
        assert "usps" in r["impersonation_keywords"] or "delivery" in r["impersonation_keywords"]

    def test_payment_request_flagged(self):
        r = extract_sms_features(DELIVERY_SCAM_SMS)
        assert r["has_payment_request"] is True

    def test_url_shortener_flagged(self):
        r = extract_sms_features(DELIVERY_SCAM_SMS)
        assert r["has_url_shortener"] is True


class TestPrizeScam:
    def test_prize_claim_detected(self):
        r = extract_sms_features(PRIZE_SCAM_SMS)
        assert r["has_prize_claim"] is True

    def test_suspicious_url_domain(self):
        r = extract_sms_features(PRIZE_SCAM_SMS)
        # win-prizes.xyz should have suspicious TLD
        all_flags = r["red_flags"]
        assert any(".xyz" in f or "suspicious" in f.lower() for f in all_flags)


class TestOTPTheft:
    def test_otp_reference_flagged(self):
        r = extract_sms_features(OTP_THEFT_SMS)
        assert r["has_credential_request"] is True
        assert len(r["otp_theft_phrases"]) > 0


class TestLegitSMS:
    def test_legit_has_no_urgency(self):
        r = extract_sms_features(LEGIT_SMS)
        assert r["has_urgency"] is False

    def test_legit_has_no_payment(self):
        r = extract_sms_features(LEGIT_SMS)
        assert r["has_payment_request"] is False

    def test_legit_minimal_flags(self):
        r = extract_sms_features(LEGIT_SMS)
        assert len(r["red_flags"]) <= 2


class TestShortLinkOnlySMS:
    def test_short_only_sms_flagged(self):
        r = extract_sms_features(SHORT_LINK_SMS)
        assert r["has_url_shortener"] is True
        # Very short SMS with only a link
        assert any("short" in f.lower() or "smishing" in f.lower() for f in r["red_flags"])
