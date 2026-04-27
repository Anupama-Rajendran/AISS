import json
from agents.base import BaseAgent
from agents.extractors.url_extractor import extract_url_features
from agents.extractors.email_extractor import extract_email_features
from agents.extractors.sms_extractor import extract_sms_features
from models.schemas import InputType


class AnalyzerAgent(BaseAgent):
    def __init__(self):
        super().__init__("analyzer_prompt.txt")

    def analyze(self, content: str, input_type: InputType) -> dict:
        # Step 1: Rule-based extraction (fast, deterministic, no LLM cost)
        pre_extracted = self._extract_features(content, input_type)

        # Step 2: Pass pre-extracted features to Claude for reasoning
        user_message = f"""
Input Type: {input_type.value}

Content to Analyze:
{content}

Pre-Extracted Features (rule-based analysis already performed):
{json.dumps(pre_extracted, indent=2)}

Using the pre-extracted features above as your foundation, complete the full analysis.
Do NOT re-derive facts already present in the pre-extracted features.
Focus on higher-level reasoning: intent, context, and any features the rule-based pass may have missed.
""".strip()

        result = self._call(user_message)

        # Merge pre-extracted red flags with Claude's output
        # Claude's red_flags take precedence; prepend any extractor flags not already covered
        existing_flags = {f.lower()[:40] for f in result.get("red_flags", [])}
        extra_flags = [
            f for f in pre_extracted.get("red_flags", [])
            if f.lower()[:40] not in existing_flags
        ]
        result["red_flags"] = extra_flags + result.get("red_flags", [])
        result["pre_extracted_features"] = pre_extracted

        return result

    def _extract_features(self, content: str, input_type: InputType) -> dict:
        if input_type == InputType.URL:
            return extract_url_features(content)
        elif input_type == InputType.EMAIL:
            # Attempt to split From header if present in pasted content
            from_header = ""
            body = content
            for line in content.splitlines():
                if line.lower().startswith("from:"):
                    from_header = line[5:].strip()
                    break
            return extract_email_features(body, from_header)
        elif input_type == InputType.SMS:
            return extract_sms_features(content)
        return {}
