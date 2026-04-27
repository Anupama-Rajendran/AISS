from __future__ import annotations

import json
import logging
import re
from pathlib import Path

import anthropic
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type

from core.config import settings

logger = logging.getLogger(__name__)

PROMPTS_DIR = Path(__file__).parent / "prompts"


def load_prompt(filename: str) -> str:
    return (PROMPTS_DIR / filename).read_text(encoding="utf-8")


def _extract_json(raw: str) -> str:
    """
    Robustly extract JSON from a Claude response that may contain:
    - Bare JSON
    - ```json ... ``` fences
    - ``` ... ``` fences (no language tag)
    - JSON embedded in prose before/after
    """
    raw = raw.strip()

    # Strip markdown code fences
    fence_match = re.search(r"```(?:json)?\s*([\s\S]+?)```", raw)
    if fence_match:
        return fence_match.group(1).strip()

    # Find the outermost JSON object
    start = raw.find("{")
    end = raw.rfind("}")
    if start != -1 and end != -1 and end > start:
        return raw[start : end + 1]

    return raw


class AgentCallError(Exception):
    """Raised when an agent fails after all retries."""
    pass


class BaseAgent:
    def __init__(self, prompt_file: str, max_tokens: int = 2048):
        self.client = anthropic.Anthropic(api_key=settings.ANTHROPIC_API_KEY)
        self.model = settings.CLAUDE_MODEL
        self.system_prompt = load_prompt(prompt_file)
        self.max_tokens = max_tokens
        self.agent_name = self.__class__.__name__

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=2, max=10),
        retry=retry_if_exception_type((anthropic.APIConnectionError, anthropic.RateLimitError)),
        reraise=True,
    )
    def _call_api(self, user_message: str) -> str:
        """Call the Claude API and return raw text response."""
        message = self.client.messages.create(
            model=self.model,
            max_tokens=self.max_tokens,
            system=self.system_prompt,
            messages=[{"role": "user", "content": user_message}],
        )
        return message.content[0].text

    def _call(self, user_message: str) -> dict:
        """
        Call Claude, parse JSON response. Retries on transient errors.
        Raises AgentCallError if all attempts fail or JSON is unparseable.
        """
        try:
            raw = self._call_api(user_message)
        except Exception as e:
            raise AgentCallError(f"{self.agent_name} API call failed: {e}") from e

        json_str = _extract_json(raw)

        try:
            return json.loads(json_str)
        except json.JSONDecodeError as e:
            logger.error(f"{self.agent_name} JSON parse error. Raw:\n{raw[:500]}")
            raise AgentCallError(
                f"{self.agent_name} returned invalid JSON: {e}"
            ) from e
