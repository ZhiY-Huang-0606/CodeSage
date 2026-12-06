"""Tests for LLMClient: model resolution and backend routing."""

import pytest
from unittest.mock import Mock, patch, MagicMock
from codesage.agents.llm_client import LLMClient


# ═══════════════════════════════════════════════════════════════
# _resolve_model
# ═══════════════════════════════════════════════════════════════

class TestResolveModel:

    def test_default_openai_model(self):
        client = LLMClient(backend="openai", model_name="gpt-4o")
        assert client._resolve_model() == "gpt-4o"

    def test_default_deepseek_model(self):
        client = LLMClient(backend="deepseek", model_name="deepseek-chat")
        assert client._resolve_model() == "deepseek-chat"

    def test_default_anthropic_model(self):
        client = LLMClient(backend="anthropic", model_name="claude-sonnet-4-6")
        assert client._resolve_model() == "claude-sonnet-4-6"

    def test_fallback_to_backend_default(self):
        """When model_name not found, falls back to backend's default."""
        client = LLMClient(backend="deepseek", model_name="unknown-model")
        resolved = client._resolve_model()
        assert resolved == "deepseek-chat"  # falls back to default

    def test_unknown_backend_fallback_to_default(self):
        client = LLMClient(backend="nonexistent", model_name="some-model")
        resolved = client._resolve_model()
        assert resolved == "some-model"  # no mapping, returns model_name as-is

    def test_deepseek_v3_maps_to_chat(self):
        client = LLMClient(backend="deepseek", model_name="deepseek-v3")
        assert client._resolve_model() == "deepseek-chat"

    def test_deepseek_r1_maps_to_reasoner(self):
        client = LLMClient(backend="deepseek", model_name="deepseek-r1")
        assert client._resolve_model() == "deepseek-reasoner"


# ═══════════════════════════════════════════════════════════════
# chat routing
# ═══════════════════════════════════════════════════════════════

class TestChatRouting:

    def test_deepseek_backend_calls_deepseek(self):
        client = LLMClient(backend="deepseek", model_name="deepseek-chat")
        with patch.object(client, '_chat_deepseek', return_value="DeepSeek response") as mock_fn:
            result = client.chat("You are a helper.", "Hello")
            mock_fn.assert_called_once()
            assert result == "DeepSeek response"

    @patch("openai.OpenAI")
    def test_deepseek_response_is_string(self, mock_openai_class):
        """Verify the mock correctly simulates a JSON string response."""
        mock_client = MagicMock()
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = '{"vulnerabilities": []}'
        mock_client.chat.completions.create.return_value = mock_response
        mock_openai_class.return_value = mock_client

        client = LLMClient(backend="deepseek", model_name="deepseek-chat")
        result = client._chat_deepseek("system", "user", 0.2, 4096)
        assert isinstance(result, str)
        assert "vulnerabilities" in result

    def test_unsupported_backend_raises(self):
        client = LLMClient(backend="unsupported", model_name="any")
        with pytest.raises(ValueError, match="Unsupported LLM backend"):
            client.chat("system", "user")

    def test_openai_backend_calls_openai(self):
        client = LLMClient(backend="openai", model_name="gpt-4o")
        with patch.object(client, '_chat_openai', return_value="OpenAI response") as mock_fn:
            result = client.chat("system", "user")
            mock_fn.assert_called_once()
            assert result == "OpenAI response"

    def test_anthropic_backend_calls_anthropic(self):
        client = LLMClient(backend="anthropic", model_name="claude-sonnet-4-6")
        with patch.object(client, '_chat_anthropic', return_value="Anthropic response") as mock_fn:
            result = client.chat("system", "user")
            mock_fn.assert_called_once()
            assert result == "Anthropic response"


# ═══════════════════════════════════════════════════════════════
# init defaults
# ═══════════════════════════════════════════════════════════════

class TestInitDefaults:

    def test_uses_settings_defaults(self):
        """When no args given, uses settings module defaults."""
        client = LLMClient()
        assert client.backend is not None
        assert client.model_name is not None

    def test_overrides_settings(self):
        client = LLMClient(backend="anthropic", model_name="custom-model")
        assert client.backend == "anthropic"
        assert client.model_name == "custom-model"
