"""
PreScreener — fast local classifier that gates the expensive Claude pipeline.

Decision logic:
  SAFE (high confidence)   → return SAFE report immediately, skip Claude
  SAFE (low confidence)    → pass to pipeline (uncertain clean content)
  SCAM (any confidence)    → pass to full 3-agent pipeline

Model: TF-IDF (char + word n-grams) + structural features → LogisticRegression
Training time: ~2s on sample data, ~15s on full UCI+PhishTank dataset
Inference: <5ms per input

Persistence: model saved to prescreener/model/prescreener.joblib
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

import numpy as np

logger = logging.getLogger(__name__)

MODEL_DIR  = Path(__file__).parent / "model"
MODEL_PATH = MODEL_DIR / "prescreener.joblib"

# Confidence threshold: only skip Claude when SAFE probability is this high
# Raised from 0.90 → 0.95: prioritise recall — fewer safe fast-paths, more reach Claude
SAFE_SKIP_THRESHOLD = 0.95


class PreScreenDecision(str, Enum):
    SAFE        = "SAFE"         # Skip Claude — high-confidence clean
    UNCERTAIN   = "UNCERTAIN"    # Send to Claude — not sure
    LIKELY_SCAM = "LIKELY_SCAM"  # Send to Claude — looks bad


@dataclass
class PreScreenResult:
    decision:     PreScreenDecision
    safe_prob:    float   # P(safe)   0–1
    scam_prob:    float   # P(scam)   0–1
    latency_ms:   float
    model_version: str = "1.0"

    @property
    def should_skip_pipeline(self) -> bool:
        """True only when we are confident enough to skip Claude."""
        return (
            self.decision == PreScreenDecision.SAFE
            and self.safe_prob >= SAFE_SKIP_THRESHOLD
        )

    @property
    def confidence_score_hint(self) -> int:
        """
        Fast confidence score estimate (0–100) for use in fallback reports.
        Not as accurate as the full pipeline — only used when skipping Claude.
        """
        return max(0, min(100, int(self.scam_prob * 100)))


class PreScreener:
    """
    Wraps the trained sklearn pipeline.
    Falls back gracefully if the model file is missing (sends everything to Claude).
    """

    def __init__(self):
        self._pipeline = None
        self._ready    = False
        self._load()

    def _load(self):
        if not MODEL_PATH.exists():
            logger.warning(
                "PreScreener model not found at %s. "
                "Run: python -m prescreener.train  to build it. "
                "All inputs will be sent to the full pipeline until then.",
                MODEL_PATH,
            )
            return
        try:
            import joblib
            # Import CombinedPipeline into scope so joblib can find the class
            from prescreener.model_def import CombinedPipeline  # noqa: F401
            self._pipeline = joblib.load(MODEL_PATH)
            self._ready    = True
            logger.info("PreScreener model loaded from %s", MODEL_PATH)
        except Exception as e:
            logger.error("PreScreener load failed: %s", e)

    def predict(self, text: str, input_type: str = "url") -> PreScreenResult:
        """
        Classify a single input. Always returns a PreScreenResult.
        If model not ready → returns UNCERTAIN (sends to Claude).
        """
        t0 = time.monotonic()

        if not self._ready or self._pipeline is None:
            return PreScreenResult(
                decision=PreScreenDecision.UNCERTAIN,
                safe_prob=0.5,
                scam_prob=0.5,
                latency_ms=(time.monotonic() - t0) * 1000,
            )

        try:
            from prescreener.features import structural_features
            struct = structural_features(text, input_type).reshape(1, -1)
            proba  = self._pipeline.predict_proba_combined(text, struct)[0]
            safe_p = float(proba[0])   # class 0 = safe
            scam_p = float(proba[1])   # class 1 = scam
        except Exception as e:
            logger.error("PreScreener inference error: %s", e)
            return PreScreenResult(
                decision=PreScreenDecision.UNCERTAIN,
                safe_prob=0.5,
                scam_prob=0.5,
                latency_ms=(time.monotonic() - t0) * 1000,
            )

        if safe_p >= SAFE_SKIP_THRESHOLD:
            decision = PreScreenDecision.SAFE
        elif scam_p >= 0.60:
            decision = PreScreenDecision.LIKELY_SCAM
        else:
            decision = PreScreenDecision.UNCERTAIN

        latency = (time.monotonic() - t0) * 1000
        logger.debug(
            "PreScreener: %s | safe=%.2f scam=%.2f | %.1fms",
            decision.value, safe_p, scam_p, latency,
        )
        return PreScreenResult(
            decision=decision,
            safe_prob=safe_p,
            scam_prob=scam_p,
            latency_ms=round(latency, 2),
        )

    @property
    def is_ready(self) -> bool:
        return self._ready
