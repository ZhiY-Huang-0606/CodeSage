"""LLM Client — unified interface for multiple LLM backends."""

from __future__ import annotations

import json
import logging
import os
import time
from typing import Optional

import httpx

from codesage.config import settings

logger = logging.getLogger(__name__)


class LLMClient:
    """Unified LLM client supporting OpenAI, Anthropic, and DeepSeek backends."""

    _instance: Optional[LLMClient] = None

    def __init__(self, backend: str = None, model_name: str = None):
        self.backend = backend or settings.default_llm_backend
        self.model_name = model_name or settings.default_llm_model

        # Use proxy from env if set
        proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or None

        # Persistent httpx client — one connection pool reused across calls
        self._http = httpx.Client(
            timeout=httpx.Timeout(connect=10.0, read=90.0, write=60.0, pool=10.0),
            proxy=proxy,
        )

        # Model mapping per backend
        self._model_map = {
            "openai": {
                "default": "gpt-4o",
                "gpt-4o": "gpt-4o",
                "gpt-4o-mini": "gpt-4o-mini",
                "o3-mini": "o3-mini",
            },
            "anthropic": {
                "default": "claude-opus-4-7",
                "claude-opus-4-7": "claude-opus-4-7",
                "claude-sonnet-4-6": "claude-sonnet-4-6",
                "claude-haiku-4-5": "claude-haiku-4-5-20251001",
            },
            "deepseek": {
                "default": "deepseek-chat",
                "deepseek-chat": "deepseek-chat",
                "deepseek-v3": "deepseek-chat",
                "deepseek-r1": "deepseek-reasoner",
                "deepseek-reasoner": "deepseek-reasoner",
            },
            "mimo": {
                "default": "mimo-v2.5-pro",
                "mimo-v2.5-pro": "mimo-v2.5-pro",
                "mimo-v2.5": "mimo-v2.5",
                "mimo-v2-pro": "mimo-v2-pro",
                "mimo-v2-flash": "mimo-v2-flash",
            },
        }

    def _resolve_model(self) -> str:
        """Resolve the actual model ID for the backend."""
        models = self._model_map.get(self.backend, {})
        return models.get(self.model_name, models.get("default", self.model_name))

    def chat(self, system_prompt: str, user_message: str,
             temperature: float = 0.2, max_tokens: int = 4096,
             max_retries: int = 3) -> str:
        """Send a chat completion request with automatic retry."""

        last_error = None
        for attempt in range(max_retries):
            try:
                if self.backend == "openai":
                    return self._chat_openai(system_prompt, user_message, temperature, max_tokens)
                elif self.backend == "anthropic":
                    return self._chat_anthropic(system_prompt, user_message, temperature, max_tokens)
                elif self.backend == "deepseek":
                    return self._chat_deepseek(system_prompt, user_message, temperature, max_tokens)
                elif self.backend == "mimo":
                    return self._chat_mimo(system_prompt, user_message, temperature, max_tokens)
                else:
                    raise ValueError(f"Unsupported LLM backend: {self.backend}")
            except Exception as e:
                last_error = e
                if attempt < max_retries - 1:
                    wait = (attempt + 1) * 5
                    logger.warning(
                        "LLM call failed (attempt %d/%d): %s — retrying in %ds...",
                        attempt + 1, max_retries, e, wait,
                    )
                    time.sleep(wait)
                else:
                    logger.error(
                        "LLM call failed after %d attempts: %s", max_retries, e
                    )

        raise last_error

    def _chat_openai(self, system: str, user: str,
                     temperature: float, max_tokens: int) -> str:
        from openai import OpenAI
        client = OpenAI(api_key=settings.openai_api_key, http_client=self._http)
        model = self._resolve_model()

        response = client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            temperature=temperature,
            max_tokens=max_tokens,
        )
        return response.choices[0].message.content

    def _chat_anthropic(self, system: str, user: str,
                        temperature: float, max_tokens: int) -> str:
        import anthropic
        client = anthropic.Anthropic(
            api_key=settings.anthropic_api_key,
            http_client=self._http,
        )
        model = self._resolve_model()

        response = client.messages.create(
            model=model,
            max_tokens=max_tokens,
            temperature=temperature,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        return response.content[0].text

    def _chat_deepseek(self, system: str, user: str,
                       temperature: float, max_tokens: int) -> str:
        from openai import OpenAI
        client = OpenAI(
            api_key=settings.deepseek_api_key,
            base_url="https://api.deepseek.com/v1",
            http_client=self._http,
        )
        model = self._resolve_model()

        response = client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            temperature=temperature,
            max_tokens=max_tokens,
        )
        return response.choices[0].message.content

    def _chat_mimo(self, system: str, user: str,
                    temperature: float, max_tokens: int) -> str:
        from openai import OpenAI
        client = OpenAI(
            api_key=settings.mimo_api_key,
            base_url=settings.mimo_base_url,
            http_client=self._http,
        )
        model = self._resolve_model()

        response = client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            temperature=temperature,
            max_tokens=max_tokens,
            extra_body={"enable_thinking": False},
        )
        return response.choices[0].message.content

    def close(self):
        """Release the HTTP client."""
        self._http.close()
