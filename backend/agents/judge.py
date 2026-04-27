"""
JudgeAgent — LLM-as-a-Judge for AISS scan reports.

Reviews the Explainer's final report for:
  - Calibration: does the confidence score match the evidence?
  - Consistency: does the threat_level match the red_flags?
  - Clarity: is the plain_english actually plain?
  - Completeness: is the recommended_action specific?

Runs as Step 4 in the pipeline (after Explainer).
Lightweight — only adjusts when clearly wrong, otherwise passes through unchanged.
"""
from __future__ import annotations

import json
import logging

from agents.base import BaseAgent
from models.schemas import InputType

logger = logging.getLogger(__name__)


class JudgeAgent(BaseAgent):
    def __init__(self):
        super().__init__("judge_prompt.txt", max_tokens=1024)

    def evaluate(
        self,
        explainer_result: dict,
        skeptic_pass_applied: bool,
    ) -> dict:
        """
        Evaluate the Explainer's output.
        Returns the judge dict; caller decides which fields to apply.
        """
        user_message = f"""
Review this scam detection report:

{json.dumps(explainer_result, indent=2)}

Skeptic Pass Applied: {skeptic_pass_applied}

Evaluate calibration, consistency, and clarity. Return your judgment as JSON.
""".strip()

        try:
            result = self._call(user_message)
            logger.info(
                f"Judge: approved={result.get('approved')} | "
                f"level={result.get('adjusted_threat_level')} | "
                f"score={result.get('adjusted_confidence_score')} | "
                f"note={result.get('judge_note', '')[:80]}"
            )
            return result
        except Exception as e:
            # Judge failure is non-fatal — return a pass-through result
            logger.warning(f"JudgeAgent failed (non-fatal): {e}")
            return {
                "approved": True,
                "adjusted_confidence_score": explainer_result.get("confidence_score", 50),
                "adjusted_threat_level": explainer_result.get("threat_level", "MEDIUM"),
                "judge_note": f"Judge skipped due to error: {e}",
                "plain_english_improved": explainer_result.get("plain_english", ""),
            }
