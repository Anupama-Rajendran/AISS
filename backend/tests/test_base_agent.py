"""
Tests for BaseAgent JSON extraction and error handling.
No real API calls — mocked throughout.
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("ANTHROPIC_API_KEY", "dummy")
os.environ.setdefault("SECRET_KEY", "dummy_secret_key_for_testing_only")

import pytest
import json
from unittest.mock import patch, MagicMock
from agents.base import _extract_json, BaseAgent, AgentCallError


class TestExtractJSON:
    def test_bare_json(self):
        raw = '{"key": "value", "num": 42}'
        result = _extract_json(raw)
        assert json.loads(result) == {"key": "value", "num": 42}

    def test_json_fenced_with_json_tag(self):
        raw = '```json\n{"threat_level": "HIGH"}\n```'
        result = _extract_json(raw)
        assert json.loads(result) == {"threat_level": "HIGH"}

    def test_json_fenced_no_tag(self):
        raw = '```\n{"threat_level": "SAFE"}\n```'
        result = _extract_json(raw)
        assert json.loads(result) == {"threat_level": "SAFE"}

    def test_json_embedded_in_prose(self):
        raw = 'Here is my analysis:\n\n{"threat_level": "MEDIUM", "score": 55}\n\nLet me know if you need more.'
        result = _extract_json(raw)
        parsed = json.loads(result)
        assert parsed["threat_level"] == "MEDIUM"

    def test_whitespace_trimmed(self):
        raw = '   \n  {"a": 1}  \n  '
        result = _extract_json(raw)
        assert json.loads(result) == {"a": 1}


class TestBaseAgentCall:
    def _make_agent(self):
        with patch("agents.base.load_prompt", return_value="system prompt"):
            agent = BaseAgent.__new__(BaseAgent)
            agent.system_prompt = "system prompt"
            agent.model = "claude-test"
            agent.max_tokens = 1024
            agent.agent_name = "TestAgent"
            # Mock the Anthropic client
            agent.client = MagicMock()
            return agent

    def test_successful_call_returns_dict(self):
        agent = self._make_agent()
        mock_response = MagicMock()
        mock_response.content = [MagicMock(text='{"result": "ok", "score": 80}')]
        agent.client.messages.create.return_value = mock_response

        result = agent._call("test message")
        assert result == {"result": "ok", "score": 80}

    def test_fenced_json_parsed(self):
        agent = self._make_agent()
        mock_response = MagicMock()
        mock_response.content = [MagicMock(text='```json\n{"threat_level": "HIGH"}\n```')]
        agent.client.messages.create.return_value = mock_response

        result = agent._call("test")
        assert result["threat_level"] == "HIGH"

    def test_invalid_json_raises_agent_call_error(self):
        agent = self._make_agent()
        mock_response = MagicMock()
        mock_response.content = [MagicMock(text="This is not JSON at all")]
        agent.client.messages.create.return_value = mock_response

        with pytest.raises(AgentCallError, match="invalid JSON"):
            agent._call("test")

    def test_api_error_raises_agent_call_error(self):
        import anthropic
        agent = self._make_agent()
        agent.client.messages.create.side_effect = anthropic.APIConnectionError(
            request=MagicMock()
        )

        with pytest.raises(AgentCallError):
            agent._call("test")
