"""
Integration tests for the 3-agent ScanPipeline.
All Claude API calls are mocked — no API key required.
Tests the full pipeline flow: Analyzer → RAG → Explainer → ScanReport.
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("ANTHROPIC_API_KEY", "dummy")
os.environ.setdefault("SECRET_KEY", "dummy_secret_key_for_testing_only")
os.environ.setdefault("CHROMA_PERSIST_DIR", "./backend/rag/chroma_db")

import json
import pytest
from unittest.mock import patch, MagicMock
from datetime import datetime, timezone

from models.schemas import ScanRequest, InputType, ThreatLevel
from agents.pipeline import ScanPipeline, _fallback_report
from agents.base import AgentCallError


# ── Fixtures: canned agent responses ──────────────────────────────────────────

ANALYZER_PHISHING_RESPONSE = {
    "input_type": "url",
    "extracted_features": {
        "domain": "paypa1.com",
        "has_ssl": False,
        "brand_impersonation": "PayPal",
        "urgency_indicators": [],
        "credential_request": True,
        "payment_request": False,
        "suspicious_links": ["http://paypa1.com/login"],
        "grammar_errors": False,
        "sender_mismatch": None,
    },
    "red_flags": [
        "Domain 'paypa1.com' is a likely lookalike of PayPal (similarity 91%)",
        "No SSL (HTTP not HTTPS)",
        "Path contains credential keyword: login",
    ],
    "initial_hypothesis": "LIKELY_SCAM",
    "hypothesis_reasoning": "The domain is a clear lookalike of PayPal with no SSL and a login path.",
    "scam_category_guess": "Phishing / Credential Theft",
    "target_victim_profile": "PayPal users attempting to log in",
}

RAG_VERIFIED_RESPONSE = {
    "rag_matches_found": 2,
    "verified_evidence": [
        {"source": "PhishTank #SAMPLE-001", "relevance": "Exact domain pattern match", "confidence_boost": 18},
        {"source": "URLhaus (abuse.ch)", "relevance": "Malicious URL pattern", "confidence_boost": 12},
    ],
    "unverified_flags": [],
    "skeptic_pass": False,
    "verification_summary": "Two matching entries found in PhishTank and URLhaus confirming this is a known phishing domain targeting PayPal users.",
    "adjusted_hypothesis": "CONFIRMED_SCAM",
}

RAG_SKEPTIC_RESPONSE = {
    "rag_matches_found": 0,
    "verified_evidence": [],
    "unverified_flags": ["Suspicious TLD", "Credential path"],
    "skeptic_pass": True,
    "verification_summary": "No matching entries found in the scam knowledge base. Confidence lowered.",
    "adjusted_hypothesis": "SUSPICIOUS",
}

EXPLAINER_HIGH_RESPONSE = {
    "threat_level": "HIGH",
    "confidence_score": 91,
    "scam_category": "Phishing / Credential Theft",
    "summary": "This URL mimics a PayPal login page to steal user credentials.",
    "red_flags": [
        "Misspelled domain (paypa1.com vs paypal.com)",
        "HTTP not HTTPS — no SSL certificate",
        "Credential-harvest login form",
    ],
    "verified_sources": ["PhishTank #SAMPLE-001", "URLhaus (abuse.ch)"],
    "recommended_action": "Do not click. Do not enter any information. Report to your email provider.",
    "plain_english": "This is a fake PayPal website designed to steal your username and password.",
    "explainer_reasoning": "Multiple independent RAG sources confirm this is a known phishing domain.",
}

EXPLAINER_LOW_RESPONSE = {
    "threat_level": "LOW",
    "confidence_score": 35,
    "scam_category": "Unknown",
    "summary": "Content contains some suspicious signals but no corroborating evidence.",
    "red_flags": ["Suspicious TLD"],
    "verified_sources": [],
    "recommended_action": "Exercise caution but no immediate threat confirmed.",
    "plain_english": "We found some warning signs but couldn't confirm this is a scam. Be cautious.",
    "explainer_reasoning": "Skeptic Pass applied — Analyzer flagged content but RAG found no evidence.",
}


# ── Helper: mock all three Claude calls ───────────────────────────────────────

def mock_pipeline(analyzer_resp, rag_resp, explainer_resp, rag_docs=None, safe_prob=0.05):
    """
    Returns a ScanPipeline with all Claude calls and PreScreener mocked.
    By default safe_prob=0.05 so the pre-screener never skips the pipeline in tests.
    """
    from prescreener.prescreener import PreScreenResult, PreScreenDecision

    pipeline = ScanPipeline.__new__(ScanPipeline)

    # Mock agents
    pipeline.analyzer = MagicMock()
    pipeline.analyzer.analyze.return_value = analyzer_resp

    pipeline.rag_verifier = MagicMock()
    pipeline.rag_verifier.verify.return_value = rag_resp

    pipeline.explainer = MagicMock()
    pipeline.explainer.explain.return_value = explainer_resp

    # Mock retriever
    pipeline.retriever = MagicMock()
    pipeline.retriever.retrieve.return_value = rag_docs or []

    # Mock prescreener — default to LIKELY_SCAM so pipeline always runs
    mock_ps = MagicMock()
    mock_ps.predict.return_value = PreScreenResult(
        decision=PreScreenDecision.LIKELY_SCAM,
        safe_prob=safe_prob,
        scam_prob=1.0 - safe_prob,
        latency_ms=2.0,
    )
    pipeline.prescreener = mock_ps

    return pipeline


# ── Tests ──────────────────────────────────────────────────────────────────────

class TestPipelinePhishingURL:
    def setup_method(self):
        self.request = ScanRequest(content="http://paypa1.com/login", input_type=InputType.URL)
        self.pipeline = mock_pipeline(
            ANALYZER_PHISHING_RESPONSE,
            RAG_VERIFIED_RESPONSE,
            EXPLAINER_HIGH_RESPONSE,
            rag_docs=[{"text": "PhishTank entry", "source": "PhishTank #SAMPLE-001", "distance": 0.12}],
        )

    def test_report_returned(self):
        report = self.pipeline.run(self.request)
        assert report is not None

    def test_threat_level_high(self):
        report = self.pipeline.run(self.request)
        assert report.threat_level == ThreatLevel.HIGH

    def test_confidence_score(self):
        report = self.pipeline.run(self.request)
        assert report.confidence_score == 91

    def test_scan_id_generated(self):
        report = self.pipeline.run(self.request)
        assert report.scan_id.startswith("scan_")

    def test_red_flags_present(self):
        report = self.pipeline.run(self.request)
        assert len(report.red_flags) > 0

    def test_verified_sources_present(self):
        report = self.pipeline.run(self.request)
        assert len(report.verified_sources) > 0

    def test_agent_reasoning_populated(self):
        report = self.pipeline.run(self.request)
        assert report.agent_reasoning.analyzer != ""
        assert report.agent_reasoning.rag_verification != ""
        assert report.agent_reasoning.explainer != ""

    def test_skeptic_pass_not_applied(self):
        report = self.pipeline.run(self.request)
        assert report.skeptic_pass_applied is False

    def test_input_type_preserved(self):
        report = self.pipeline.run(self.request)
        assert report.input_type == InputType.URL

    def test_scan_timestamp_set(self):
        report = self.pipeline.run(self.request)
        assert report.scan_timestamp is not None
        assert report.scan_timestamp.tzinfo is not None

    def test_all_three_agents_called(self):
        self.pipeline.run(self.request)
        self.pipeline.analyzer.analyze.assert_called_once()
        self.pipeline.rag_verifier.verify.assert_called_once()
        self.pipeline.explainer.explain.assert_called_once()

    def test_retriever_called_with_red_flags(self):
        self.pipeline.run(self.request)
        call_kwargs = self.pipeline.retriever.retrieve.call_args
        assert call_kwargs.kwargs["red_flags"] == ANALYZER_PHISHING_RESPONSE["red_flags"]


class TestSkepticPass:
    def setup_method(self):
        self.request = ScanRequest(content="http://somesite.xyz/account", input_type=InputType.URL)
        self.pipeline = mock_pipeline(
            {**ANALYZER_PHISHING_RESPONSE, "initial_hypothesis": "SUSPICIOUS"},
            RAG_SKEPTIC_RESPONSE,
            EXPLAINER_LOW_RESPONSE,
        )

    def test_skeptic_pass_applied(self):
        report = self.pipeline.run(self.request)
        assert report.skeptic_pass_applied is True

    def test_low_confidence_when_no_rag_evidence(self):
        report = self.pipeline.run(self.request)
        assert report.confidence_score < 60

    def test_threat_level_not_critical(self):
        report = self.pipeline.run(self.request)
        assert report.threat_level not in (ThreatLevel.CRITICAL, ThreatLevel.HIGH)


class TestPipelineSMSScam:
    def test_sms_input_type_preserved(self):
        request = ScanRequest(
            content="USPS: Your package could not be delivered. Pay $3.99: http://bit.ly/usps",
            input_type=InputType.SMS,
        )
        pipeline = mock_pipeline(
            {**ANALYZER_PHISHING_RESPONSE, "input_type": "sms"},
            RAG_VERIFIED_RESPONSE,
            EXPLAINER_HIGH_RESPONSE,
        )
        report = pipeline.run(request)
        assert report.input_type == InputType.SMS


class TestPipelineEmailScam:
    def test_email_input_type_preserved(self):
        request = ScanRequest(
            content="Dear customer, your account will be suspended. Verify at http://paypa1.xyz",
            input_type=InputType.EMAIL,
        )
        pipeline = mock_pipeline(
            {**ANALYZER_PHISHING_RESPONSE, "input_type": "email"},
            RAG_VERIFIED_RESPONSE,
            EXPLAINER_HIGH_RESPONSE,
        )
        report = pipeline.run(request)
        assert report.input_type == InputType.EMAIL


class TestPipelineErrorHandling:
    def test_analyzer_failure_returns_fallback(self):
        from prescreener.prescreener import PreScreenResult, PreScreenDecision
        request = ScanRequest(content="http://example.com", input_type=InputType.URL)
        pipeline = ScanPipeline.__new__(ScanPipeline)
        pipeline.analyzer = MagicMock()
        pipeline.analyzer.analyze.side_effect = AgentCallError("API down")
        pipeline.rag_verifier = MagicMock()
        pipeline.explainer = MagicMock()
        pipeline.retriever = MagicMock()
        pipeline.retriever.retrieve.return_value = []
        mock_ps = MagicMock()
        mock_ps.predict.return_value = PreScreenResult(
            decision=PreScreenDecision.LIKELY_SCAM,
            safe_prob=0.05, scam_prob=0.95, latency_ms=2.0,
        )
        pipeline.prescreener = mock_ps

        report = pipeline.run(request)
        # Should return a fallback report, not raise
        assert report is not None
        assert report.confidence_score == 0
        assert report.scam_category == "Analysis Error"

    def test_rag_verifier_failure_degrades_gracefully(self):
        """If RAG verifier fails, pipeline should continue with degraded result."""
        request = ScanRequest(content="http://paypa1.com/login", input_type=InputType.URL)
        pipeline = mock_pipeline(
            ANALYZER_PHISHING_RESPONSE,
            {},  # will be replaced by side_effect
            EXPLAINER_HIGH_RESPONSE,
        )
        pipeline.rag_verifier.verify.side_effect = AgentCallError("RAG down")
        # Explainer gets called with degraded rag_result — still returns a report
        pipeline.explainer.explain.return_value = EXPLAINER_HIGH_RESPONSE

        report = pipeline.run(request)
        assert report is not None
        # Explainer was still called
        pipeline.explainer.explain.assert_called_once()

    def test_explainer_failure_returns_fallback(self):
        request = ScanRequest(content="http://paypa1.com/login", input_type=InputType.URL)
        pipeline = mock_pipeline(
            ANALYZER_PHISHING_RESPONSE,
            RAG_VERIFIED_RESPONSE,
            {},
        )
        pipeline.explainer.explain.side_effect = AgentCallError("Explainer down")

        report = pipeline.run(request)
        assert report.confidence_score == 0
        assert report.scam_category == "Analysis Error"

    def test_fallback_report_structure(self):
        request = ScanRequest(content="http://example.com", input_type=InputType.URL)
        report = _fallback_report(request, "test error")
        assert report.scan_id.startswith("scan_")
        assert report.threat_level == ThreatLevel.MEDIUM
        assert len(report.red_flags) > 0
        assert report.recommended_action != ""
        assert report.input_type == InputType.URL


class TestThreatLevelMapping:
    """Ensure all valid threat levels can be returned from the pipeline."""

    @pytest.mark.parametrize("level,score", [
        ("SAFE", 10),
        ("LOW", 30),
        ("MEDIUM", 55),
        ("HIGH", 80),
        ("CRITICAL", 95),
    ])
    def test_all_threat_levels_valid(self, level, score):
        request = ScanRequest(content="http://example.com", input_type=InputType.URL)
        explainer_resp = {**EXPLAINER_HIGH_RESPONSE, "threat_level": level, "confidence_score": score}
        pipeline = mock_pipeline(ANALYZER_PHISHING_RESPONSE, RAG_VERIFIED_RESPONSE, explainer_resp)
        report = pipeline.run(request)
        assert report.threat_level == ThreatLevel(level)
        assert report.confidence_score == score
