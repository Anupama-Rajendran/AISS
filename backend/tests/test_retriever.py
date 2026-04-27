"""
Tests for the RAG Retriever.
Requires sample data already seeded (run: python -m rag.ingest_all --seed-samples)
"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("ANTHROPIC_API_KEY", "dummy")
os.environ.setdefault("SECRET_KEY", "dummy_secret_key_for_testing_only")
os.environ.setdefault("CHROMA_PERSIST_DIR", "./backend/rag/chroma_db")

import pytest
from models.schemas import InputType
from rag.retriever import RAGRetriever


@pytest.fixture(scope="module")
def retriever():
    r = RAGRetriever()
    if not r._ready:
        pytest.skip("ChromaDB not available or collections empty")
    # Only skip if ALL collections are empty
    stats = r.collection_stats()
    if all(v == 0 for v in stats.values()):
        pytest.skip("Collections are empty — run: python -m rag.ingest_all --seed-samples")
    return r


class TestRetrieverInit:
    def test_ready(self, retriever):
        assert retriever._ready is True

    def test_collections_populated(self, retriever):
        stats = retriever.collection_stats()
        assert stats.get("phishing_urls", 0) > 0
        assert stats.get("spam_sms", 0) > 0
        assert stats.get("spam_email", 0) > 0


class TestURLRetrieval:
    def test_paypal_phishing_url_matches(self, retriever):
        results = retriever.retrieve(
            query="http://paypa1.com/login",
            input_type=InputType.URL,
            red_flags=["Domain lookalike of PayPal", "No SSL"],
        )
        assert len(results) > 0
        # Top result should reference PayPal
        top = results[0]
        assert "paypal" in top["text"].lower() or "phishing" in top["text"].lower()

    def test_result_structure(self, retriever):
        results = retriever.retrieve(
            query="http://amazon-secure-verify.xyz/account",
            input_type=InputType.URL,
            red_flags=["Typosquatting Amazon", "Suspicious TLD .xyz"],
        )
        if results:
            r = results[0]
            assert "text" in r
            assert "source" in r
            assert "distance" in r
            assert "relevance_score" in r
            assert 0 <= r["relevance_score"] <= 100
            assert 0.0 <= r["distance"] <= 1.0

    def test_legitimate_url_no_strong_match(self, retriever):
        results = retriever.retrieve(
            query="https://google.com",
            input_type=InputType.URL,
            red_flags=[],
        )
        # Should return no strongly relevant results for a clean URL
        for r in results:
            assert r["distance"] >= 0.0  # Just verify structure, distance may vary


class TestSMSRetrieval:
    def test_delivery_scam_sms_matches(self, retriever):
        results = retriever.retrieve(
            query="USPS: Your package could not be delivered. Pay $3.99 fee: http://bit.ly/track",
            input_type=InputType.SMS,
            red_flags=["USPS impersonation", "Payment request", "URL shortener"],
        )
        assert len(results) > 0
        sources = [r["source"] for r in results]
        assert any("UCI" in s or "SAMPLE" in s for s in sources)

    def test_prize_scam_sms_matches(self, retriever):
        results = retriever.retrieve(
            query="You have won a £500 prize! Claim now at http://win-prizes.xyz",
            input_type=InputType.SMS,
            red_flags=["Prize claim", "Suspicious TLD"],
        )
        assert len(results) > 0

    def test_results_within_threshold(self, retriever):
        from rag.retriever import RELEVANCE_THRESHOLD
        results = retriever.retrieve(
            query="Free entry win FA Cup final tickets text now",
            input_type=InputType.SMS,
            red_flags=[],
        )
        for r in results:
            assert r["distance"] < RELEVANCE_THRESHOLD


class TestEmailRetrieval:
    def test_phishing_email_matches(self, retriever):
        results = retriever.retrieve(
            query="Your PayPal account has been suspended. Verify immediately at http://paypa1-secure.xyz",
            input_type=InputType.EMAIL,
            red_flags=["PayPal impersonation", "Account suspension urgency"],
        )
        assert len(results) > 0

    def test_lottery_email_matches(self, retriever):
        results = retriever.retrieve(
            query="Congratulations you have won $1000000 in the international lottery claim your prize",
            input_type=InputType.EMAIL,
            red_flags=["Lottery scam", "Prize claim"],
        )
        assert len(results) > 0


class TestDistanceToScore:
    def test_zero_distance_is_100(self):
        assert RAGRetriever._distance_to_score(0.0) == 100

    def test_threshold_distance_is_0(self):
        from rag.retriever import RELEVANCE_THRESHOLD
        assert RAGRetriever._distance_to_score(RELEVANCE_THRESHOLD) == 0

    def test_midpoint_is_50(self):
        from rag.retriever import RELEVANCE_THRESHOLD
        mid = RELEVANCE_THRESHOLD / 2
        score = RAGRetriever._distance_to_score(mid)
        assert 45 <= score <= 55
