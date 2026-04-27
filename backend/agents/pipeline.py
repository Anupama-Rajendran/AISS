from __future__ import annotations

import uuid
import logging
import time
import re
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from agents.analyzer import AnalyzerAgent
from agents.rag_verifier import RAGVerificationAgent
from agents.explainer import ExplainerAgent
from agents.judge import JudgeAgent
from agents.base import AgentCallError
from rag.retriever import RAGRetriever
from prescreener.prescreener import PreScreener, PreScreenDecision
from models.schemas import ScanRequest, ScanReport, AgentReasoning, ThreatLevel, InputType

logger = logging.getLogger(__name__)

# Shared thread pool for running the synchronous pipeline from async FastAPI routes
_executor = ThreadPoolExecutor(max_workers=4)


def _fallback_report(request: ScanRequest, error: str) -> ScanReport:
    """
    Return a safe, conservative report when the pipeline fails.
    Does not expose internal error details to the user.
    """
    return ScanReport(
        scan_id=f"scan_{uuid.uuid4().hex[:12]}",
        threat_level=ThreatLevel.MEDIUM,
        confidence_score=0,
        scam_category="Analysis Error",
        summary="Analysis could not be completed. Treat with caution.",
        red_flags=["Automated analysis failed — manual review recommended"],
        verified_sources=[],
        recommended_action="We were unable to complete the analysis. If in doubt, do not click or respond.",
        plain_english="Our AI analysis ran into a problem. We could not determine whether this content is safe. When in doubt, treat it as suspicious.",
        agent_reasoning=AgentReasoning(
            analyzer="Pipeline error — see logs",
            rag_verification="Not reached",
            explainer="Not reached",
        ),
        skeptic_pass_applied=False,
        input_type=request.input_type,
        scan_timestamp=datetime.now(timezone.utc),
    )


def _needs_full_analysis(content: str, input_type) -> bool:
    """
    Determines whether a URL needs the full Claude pipeline even if the
    PreScreener returns a high-confidence SAFE score.

    The PreScreener only evaluates text/structural signals — it scores
    'twitter.com' as safe because the DOMAIN is trusted. But scams live
    in the PATH and USERNAME, not the domain:
        twitter.com/VltalkButerin        ← celebrity impersonation
        github.com/user/malicious-page   ← GitHub Pages phishing
        paypal.com.verify-login.xyz/auth ← subdomain brand trick
        google.com/url?q=evil.xyz        ← open redirect abuse

    Rules (URL only — SMS/email always use the full pipeline anyway):
      • Root domain only  (https://github.com  or  https://github.com/)
        → PreScreener fast-path is sufficient.
      • Has a non-trivial path, query string, or fragment
        → Always run the full Claude pipeline.
    """
    if input_type.value != "url":
        return False  # SMS and email are never fast-pathed anyway

    try:
        parsed = urlparse(content.strip())
        path     = parsed.path.rstrip("/")   # "" or "/page/sub"
        query    = parsed.query              # "verify=1&session=abc"
        fragment = parsed.fragment           # "section"

        # Any path segment, query parameter, or fragment = needs Claude
        if path or query or fragment:
            return True

        return False  # bare root domain — PreScreener is sufficient
    except Exception:
        return True  # if we can't parse it, be conservative — use Claude


def _presscreen_safe_context(content: str, input_type) -> tuple[str, str]:
    """
    Generate a contextual summary + plain_english for PreScreener SAFE fast-path.
    Returns (summary, plain_english).
    """
    content_stripped = content.strip()

    if input_type.value == "url":
        try:
            parsed = urlparse(content_stripped)
            domain = parsed.netloc or parsed.path
            # Strip www. prefix for display
            display_domain = re.sub(r"^www\.", "", domain)
            scheme = parsed.scheme.upper() if parsed.scheme else "HTTPS"
            path = parsed.path or ""

            # Well-known trusted domain labels
            TRUSTED_LABELS: dict[str, str] = {
                "github.com":       "a well-known open-source code hosting platform",
                "google.com":       "Google's official domain",
                "microsoft.com":    "Microsoft's official domain",
                "apple.com":        "Apple's official domain",
                "amazon.com":       "Amazon's official domain",
                "wikipedia.org":    "Wikipedia, the free encyclopaedia",
                "stackoverflow.com":"Stack Overflow, a developer Q&A platform",
                "youtube.com":      "YouTube, Google's video platform",
                "linkedin.com":     "LinkedIn, a professional networking platform",
                "twitter.com":      "X (formerly Twitter), a social media platform",
                "x.com":            "X (formerly Twitter), a social media platform",
                "reddit.com":       "Reddit, a community discussion platform",
                "npmjs.com":        "npm, the Node.js package registry",
                "pypi.org":         "PyPI, the Python package index",
                "docs.python.org":  "the official Python documentation",
                "anthropic.com":    "Anthropic's official website",
                "openai.com":       "OpenAI's official website",
            }

            # Check for .edu domains
            label = TRUSTED_LABELS.get(display_domain)
            if label is None:
                if display_domain.endswith(".edu"):
                    inst = display_domain.replace(".edu", "").split(".")[-1].upper()
                    label = f"an accredited educational institution ({inst}.edu)"
                elif display_domain.endswith(".gov"):
                    label = f"an official government website ({display_domain})"
                elif display_domain.endswith(".ac.uk"):
                    label = f"a UK academic institution ({display_domain})"
                else:
                    label = f"a domain with no scam indicators ({display_domain})"

            summary = (
                f"URL is hosted on {display_domain}, {label}. "
                f"No phishing patterns, typosquatting, suspicious TLDs, or URL tricks detected."
            )
            plain_english = (
                f"This {scheme} link points to {display_domain}, which is {label}. "
                f"Our classifier found no signs of phishing, credential harvesting, or scam activity. "
                f"It appears safe to visit."
            )
        except Exception:
            summary = "URL has no scam indicators detected by pre-screening."
            plain_english = "This URL looks safe. Our pre-screening classifier found no signs of scam activity."

    elif input_type.value == "sms":
        summary = "SMS message contains no phishing links, urgency triggers, or scam patterns."
        plain_english = (
            "This SMS message was checked for common scam patterns — suspicious links, "
            "fake delivery notices, prize claims, and urgent payment requests — and none were found. "
            "It appears to be a legitimate message."
        )

    elif input_type.value == "email":
        summary = "Email content shows no signs of phishing, spoofing, or social engineering."
        plain_english = (
            "This email was checked for phishing tactics, spoofed sender patterns, "
            "credential-harvesting links, and social engineering language — none were detected. "
            "It appears to be a legitimate email."
        )

    else:
        summary = "Content appears safe. No scam indicators detected."
        plain_english = "This content looks safe. Our pre-screening classifier found no signs of scam activity."

    return summary, plain_english


class ScanPipeline:
    """
    Orchestrates the 3-agent pipeline:
      1. AnalyzerAgent          — rule-based extraction + Claude reasoning
      2. RAGVerificationAgent   — semantic evidence cross-reference
      3. ExplainerAgent         — final user-facing report

    Skeptic Pass: if Analyzer flags as suspicious but RAG finds no evidence,
    confidence is lowered rather than issuing a false positive.
    """

    def __init__(self):
        self.analyzer     = AnalyzerAgent()
        self.rag_verifier = RAGVerificationAgent()
        self.explainer    = ExplainerAgent()
        self.judge        = JudgeAgent()
        self.retriever    = RAGRetriever()
        self.prescreener  = PreScreener()

    # ------------------------------------------------------------------
    # Sync run (called directly in tests or from thread pool)
    # ------------------------------------------------------------------

    def run(self, request: ScanRequest) -> ScanReport:
        content = request.content
        input_type = request.input_type
        t_start = time.monotonic()

        logger.info(f"Pipeline start | type={input_type.value} | content={content[:60]!r}")

        # ── Step 0: PreScreener (local SLM, <50ms) ──────────────────────
        pre = self.prescreener.predict(content, input_type.value)
        logger.info(
            f"PreScreener: {pre.decision.value} | "
            f"safe={pre.safe_prob:.2f} scam={pre.scam_prob:.2f} | {pre.latency_ms:.1f}ms"
        )
        if pre.should_skip_pipeline and not _needs_full_analysis(content, input_type):
            logger.info("PreScreener: SAFE with high confidence — skipping Claude pipeline")
            _summary, _plain_english = _presscreen_safe_context(content, input_type)
            return ScanReport(
                scan_id=f"scan_{uuid.uuid4().hex[:12]}",
                threat_level=ThreatLevel.SAFE,
                confidence_score=int((1 - pre.scam_prob) * 20),  # max 20 for pre-screen safe
                scam_category="No Threat Detected",
                summary=_summary,
                red_flags=[],
                verified_sources=[],
                recommended_action="No action required.",
                plain_english=_plain_english,
                agent_reasoning=AgentReasoning(
                    analyzer=f"PreScreener: SAFE (p={pre.safe_prob:.2f}). Full analysis skipped.",
                    rag_verification="Not required.",
                    explainer="Not required.",
                ),
                skeptic_pass_applied=False,
                input_type=input_type,
                scan_timestamp=datetime.now(timezone.utc),
            )

        # ── Step 1: Analyzer Agent ──────────────────────────────────────
        try:
            t0 = time.monotonic()
            analyzer_result = self.analyzer.analyze(content, input_type)
            logger.info(f"Analyzer done in {time.monotonic()-t0:.2f}s | "
                        f"hypothesis={analyzer_result.get('initial_hypothesis')}")
        except AgentCallError as e:
            logger.error(f"Analyzer failed: {e}")
            return _fallback_report(request, str(e))

        # ── Step 2: RAG Retrieval ───────────────────────────────────────
        t0 = time.monotonic()
        rag_context = self.retriever.retrieve(
            query=content,
            input_type=input_type,
            red_flags=analyzer_result.get("red_flags", []),
        )
        logger.info(f"RAG retrieval done in {time.monotonic()-t0:.2f}s | "
                    f"matches={len(rag_context)}")

        # ── Step 3: RAG Verification Agent ──────────────────────────────
        try:
            t0 = time.monotonic()
            rag_result = self.rag_verifier.verify(
                content, input_type, analyzer_result, rag_context
            )
            logger.info(f"RAG verifier done in {time.monotonic()-t0:.2f}s | "
                        f"skeptic_pass={rag_result.get('skeptic_pass')} | "
                        f"rag_matches={rag_result.get('rag_matches_found')}")
        except AgentCallError as e:
            logger.error(f"RAG Verifier failed: {e}")
            # Degrade gracefully — continue with empty verification
            rag_result = {
                "rag_matches_found": 0,
                "verified_evidence": [],
                "unverified_flags": analyzer_result.get("red_flags", []),
                "skeptic_pass": True,
                "verification_summary": "RAG verification unavailable.",
                "adjusted_hypothesis": "SUSPICIOUS",
            }

        # ── Step 4: Explainer Agent ─────────────────────────────────────
        try:
            t0 = time.monotonic()
            explainer_result = self.explainer.explain(
                content, input_type, analyzer_result, rag_result, rag_context
            )
            logger.info(f"Explainer done in {time.monotonic()-t0:.2f}s | "
                        f"threat={explainer_result.get('threat_level')} | "
                        f"score={explainer_result.get('confidence_score')}")
        except AgentCallError as e:
            logger.error(f"Explainer failed: {e}")
            return _fallback_report(request, str(e))

        # ── Step 5: Judge Agent (LLM-as-a-Judge) ───────────────────────
        skeptic_applied = bool(rag_result.get("skeptic_pass", False))
        t0 = time.monotonic()
        judge_result = self.judge.evaluate(explainer_result, skeptic_applied)
        logger.info(f"Judge done in {time.monotonic()-t0:.2f}s | "
                    f"approved={judge_result.get('approved')} | "
                    f"note={judge_result.get('judge_note', '')[:60]}")

        # Apply judge adjustments — use corrected values if judge overrode them
        final_threat_level   = judge_result.get("adjusted_threat_level",  explainer_result["threat_level"])
        final_confidence     = judge_result.get("adjusted_confidence_score", int(explainer_result["confidence_score"]))
        final_plain_english  = judge_result.get("plain_english_improved",  explainer_result["plain_english"])
        judge_note           = judge_result.get("judge_note", "")

        # ── Step 6: Assemble ScanReport ─────────────────────────────────
        report = ScanReport(
            scan_id=f"scan_{uuid.uuid4().hex[:12]}",
            threat_level=ThreatLevel(final_threat_level),
            confidence_score=int(final_confidence),
            scam_category=explainer_result["scam_category"],
            summary=explainer_result["summary"],
            red_flags=explainer_result.get("red_flags", []),
            verified_sources=explainer_result.get("verified_sources", []),
            recommended_action=explainer_result["recommended_action"],
            plain_english=final_plain_english,
            agent_reasoning=AgentReasoning(
                analyzer=analyzer_result.get("hypothesis_reasoning", ""),
                rag_verification=rag_result.get("verification_summary", ""),
                explainer=explainer_result.get("explainer_reasoning", "")
                          + (f"\n\n[Judge] {judge_note}" if judge_note else ""),
            ),
            skeptic_pass_applied=skeptic_applied,
            input_type=input_type,
            scan_timestamp=datetime.now(timezone.utc),
        )

        logger.info(f"Pipeline complete in {time.monotonic()-t_start:.2f}s | "
                    f"scan_id={report.scan_id} | "
                    f"threat={report.threat_level.value} | score={report.confidence_score}")
        return report

    # ------------------------------------------------------------------
    # Async wrapper — runs the sync pipeline in thread pool
    # ------------------------------------------------------------------

    async def run_async(self, request: ScanRequest) -> ScanReport:
        import asyncio
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(_executor, self.run, request)
