"""
Tests for PreScreener: feature extraction, model inference, pipeline gate.
Model must be trained before running these tests:
    python -m prescreener.train --seed-only
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("ANTHROPIC_API_KEY", "dummy")
os.environ.setdefault("SECRET_KEY", "dummy_secret_key_for_testing_only")

import pytest
import numpy as np
from unittest.mock import patch, MagicMock

from prescreener.features import structural_features, FEATURE_DIM
from prescreener.prescreener import (
    PreScreener, PreScreenResult, PreScreenDecision, SAFE_SKIP_THRESHOLD
)


# ── Feature extraction tests ──────────────────────────────────────────────────

class TestStructuralFeatures:
    def test_returns_correct_shape(self):
        f = structural_features("https://google.com", "url")
        assert f.shape == (FEATURE_DIM,)

    def test_https_url_has_https_flag(self):
        f = structural_features("https://google.com", "url")
        assert f[1] == 1.0   # has_https

    def test_http_url_no_https_flag(self):
        f = structural_features("http://evil.com/login", "url")
        assert f[1] == 0.0   # no https
        assert f[0] == 1.0   # has_http

    def test_shortener_flagged(self):
        f = structural_features("http://bit.ly/abc123", "url")
        assert f[2] == 1.0   # has_shortener

    def test_ip_host_flagged(self):
        f = structural_features("http://192.168.1.1/login", "url")
        assert f[3] == 1.0   # has_ip_host

    def test_suspicious_tld_flagged(self):
        f = structural_features("http://paypal-secure.xyz/verify", "url")
        assert f[4] == 1.0   # has_sus_tld

    def test_urgency_detected(self):
        f = structural_features("URGENT: Your account is suspended. Verify immediately.", "sms")
        assert f[7] == 1.0   # has_urgency

    def test_prize_detected(self):
        f = structural_features("Congratulations! You have won a prize!", "sms")
        assert f[8] == 1.0   # has_prize

    def test_payment_detected(self):
        f = structural_features("Pay the delivery fee to release your package.", "sms")
        assert f[9] == 1.0   # has_payment

    def test_credential_detected(self):
        f = structural_features("Please provide your password and OTP to verify.", "email")
        assert f[10] == 1.0  # has_cred_req

    def test_url_type_flag(self):
        f_url = structural_features("http://example.com", "url")
        f_sms = structural_features("hello world", "sms")
        assert f_url[14] == 1.0
        assert f_sms[14] == 0.0

    def test_clean_url_minimal_flags(self):
        f = structural_features("https://google.com", "url")
        # Only https flag and url_type should be set; all threat signals should be 0
        assert f[2] == 0.0   # no shortener
        assert f[3] == 0.0   # no ip
        assert f[4] == 0.0   # no sus tld
        assert f[7] == 0.0   # no urgency
        assert f[8] == 0.0   # no prize


# ── PreScreenResult tests ─────────────────────────────────────────────────────

class TestPreScreenResult:
    def test_should_skip_when_safe_and_high_prob(self):
        r = PreScreenResult(
            decision=PreScreenDecision.SAFE,
            safe_prob=0.95,
            scam_prob=0.05,
            latency_ms=3.0,
        )
        assert r.should_skip_pipeline is True

    def test_should_not_skip_when_safe_low_prob(self):
        r = PreScreenResult(
            decision=PreScreenDecision.SAFE,
            safe_prob=0.85,   # below threshold
            scam_prob=0.15,
            latency_ms=3.0,
        )
        assert r.should_skip_pipeline is False

    def test_should_not_skip_when_uncertain(self):
        r = PreScreenResult(
            decision=PreScreenDecision.UNCERTAIN,
            safe_prob=0.55,
            scam_prob=0.45,
            latency_ms=3.0,
        )
        assert r.should_skip_pipeline is False

    def test_should_not_skip_when_scam(self):
        r = PreScreenResult(
            decision=PreScreenDecision.LIKELY_SCAM,
            safe_prob=0.10,
            scam_prob=0.90,
            latency_ms=3.0,
        )
        assert r.should_skip_pipeline is False

    def test_confidence_score_hint(self):
        r = PreScreenResult(
            decision=PreScreenDecision.LIKELY_SCAM,
            safe_prob=0.10,
            scam_prob=0.90,
            latency_ms=2.0,
        )
        assert r.confidence_score_hint == 90


# ── PreScreener model inference tests ─────────────────────────────────────────

class TestPreScreenerInference:
    @pytest.fixture(scope="class")
    def screener(self):
        ps = PreScreener()
        if not ps.is_ready:
            pytest.skip("PreScreener model not trained. Run: python -m prescreener.train --seed-only")
        return ps

    def test_is_ready(self, screener):
        assert screener.is_ready is True

    def test_clean_url_classified_safe(self, screener):
        result = screener.predict("https://google.com", "url")
        assert result.decision == PreScreenDecision.SAFE
        assert result.safe_prob > result.scam_prob

    def test_obvious_phishing_url_not_safe(self, screener):
        result = screener.predict("http://paypa1.com/login", "url")
        assert result.decision != PreScreenDecision.SAFE

    def test_spam_sms_not_safe(self, screener):
        result = screener.predict(
            "URGENT: Your account has been suspended. Verify at http://paypa1.com/secure",
            "sms"
        )
        assert result.decision != PreScreenDecision.SAFE

    def test_result_probs_sum_to_one(self, screener):
        result = screener.predict("https://example.com", "url")
        assert abs(result.safe_prob + result.scam_prob - 1.0) < 0.01

    def test_latency_under_200ms(self, screener):
        result = screener.predict("https://google.com", "url")
        assert result.latency_ms < 200.0

    def test_returns_result_when_not_ready(self):
        ps = PreScreener.__new__(PreScreener)
        ps._pipeline = None
        ps._ready    = False
        result = ps.predict("http://example.com", "url")
        assert result.decision == PreScreenDecision.UNCERTAIN
        assert result.should_skip_pipeline is False


# ── Pipeline gate integration tests ──────────────────────────────────────────

class TestPipelineGate:
    """Test that the pre-screener correctly gates the Claude pipeline."""

    def _make_pipeline(self, safe_prob: float, scam_prob: float, decision: PreScreenDecision):
        from agents.pipeline import ScanPipeline
        pipeline = ScanPipeline.__new__(ScanPipeline)
        pipeline.analyzer     = MagicMock()
        pipeline.rag_verifier = MagicMock()
        pipeline.explainer    = MagicMock()
        pipeline.retriever    = MagicMock()
        pipeline.retriever.retrieve.return_value = []

        # Mock pre-screener
        mock_ps = MagicMock()
        mock_ps.predict.return_value = PreScreenResult(
            decision=decision,
            safe_prob=safe_prob,
            scam_prob=scam_prob,
            latency_ms=2.5,
        )
        pipeline.prescreener = mock_ps
        return pipeline

    def test_high_confidence_safe_skips_all_agents(self):
        from models.schemas import ScanRequest, InputType
        pipeline = self._make_pipeline(0.97, 0.03, PreScreenDecision.SAFE)
        request  = ScanRequest(content="https://google.com", input_type=InputType.URL)

        report = pipeline.run(request)

        # Claude agents should NOT be called
        pipeline.analyzer.analyze.assert_not_called()
        pipeline.rag_verifier.verify.assert_not_called()
        pipeline.explainer.explain.assert_not_called()

        # Report should be SAFE
        from models.schemas import ThreatLevel
        assert report.threat_level == ThreatLevel.SAFE

    def test_scam_decision_calls_full_pipeline(self):
        from models.schemas import ScanRequest, InputType, ThreatLevel
        pipeline = self._make_pipeline(0.08, 0.92, PreScreenDecision.LIKELY_SCAM)

        # Wire agents with valid responses
        pipeline.analyzer.analyze.return_value = {
            "red_flags": ["typosquatting"],
            "initial_hypothesis": "LIKELY_SCAM",
            "hypothesis_reasoning": "Domain lookalike.",
            "scam_category_guess": "Phishing",
        }
        pipeline.rag_verifier.verify.return_value = {
            "rag_matches_found": 1,
            "verified_evidence": [],
            "unverified_flags": [],
            "skeptic_pass": False,
            "verification_summary": "One match found.",
            "adjusted_hypothesis": "CONFIRMED_SCAM",
        }
        pipeline.explainer.explain.return_value = {
            "threat_level": "HIGH",
            "confidence_score": 85,
            "scam_category": "Phishing",
            "summary": "Phishing site.",
            "red_flags": ["typosquatting"],
            "verified_sources": [],
            "recommended_action": "Do not click.",
            "plain_english": "Fake site.",
            "explainer_reasoning": "High confidence.",
        }
        request = ScanRequest(content="http://paypa1.com/login", input_type=InputType.URL)
        report  = pipeline.run(request)

        # Full pipeline should have run
        pipeline.analyzer.analyze.assert_called_once()
        pipeline.rag_verifier.verify.assert_called_once()
        pipeline.explainer.explain.assert_called_once()
        assert report.threat_level == ThreatLevel.HIGH
