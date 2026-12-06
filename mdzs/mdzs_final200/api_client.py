"""Small DeepSeek JSON transport. Reuses installed httpx and application settings."""
from __future__ import annotations

import time
import httpx


class DeepSeekJSONClient:
    def __init__(self, *, key, base_url, model, effort="low", timeout=180,
                 max_attempts=3, transport=None):
        self.key, self.base_url, self.model = key, base_url.rstrip("/"), model
        self.effort, self.max_attempts = effort, max_attempts
        self._http = httpx.Client(timeout=httpx.Timeout(timeout, connect=10),
                                  transport=transport, trust_env=transport is None)
        self.stats = {"requests": 0, "input_tokens": 0, "output_tokens": 0}
        self.last_response_metadata = {}
        self._request_limit = 8
        self._stop_check = lambda: None

    def set_stop_callback(self, callback):
        self._stop_check = callback

    def set_request_budget(self, remaining):
        self._request_limit = self.stats['requests'] + max(0, int(remaining))

    def chat(self, *, system_prompt, user_message, temperature=0.1,
             max_tokens=16384, thinking="enabled"):
        self.last_response_metadata = {'retry_events': []}
        if not self.key:
            raise ValueError("Missing DEEPSEEK_API_KEY; use the existing project configuration")
        if thinking not in {"enabled", "disabled"}:
            raise ValueError("Invalid thinking control")
        body = {"model": self.model, "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_message}],
            "max_tokens": max_tokens, "response_format": {"type": "json_object"},
            "thinking": {"type": thinking}}
        if thinking == "enabled":
            body["reasoning_effort"] = self.effort
        else:
            body["temperature"] = temperature
        for attempt in range(self.max_attempts):
            try:
                self._stop_check()
                if self.stats['requests'] >= self._request_limit:
                    raise RuntimeError('Per-sample HTTP request budget exhausted')
                self.stats["requests"] += 1
                response = self._http.post(self.base_url + "/chat/completions",
                    headers={"Authorization": "Bearer " + self.key}, json=body)
                if (response.status_code == 429 or response.status_code >= 500) and self._can_retry(attempt):
                    self._backoff(attempt, 'HTTP '+str(response.status_code))
                    continue
                if response.is_error:
                    # Never include raw response/error headers containing credentials.
                    raise RuntimeError(f"DeepSeek HTTP {response.status_code}; check model, key and endpoint")
                data = response.json()
                usage = data.get("usage") or {}
                for source, target in (("prompt_tokens", "input_tokens"), ("completion_tokens", "output_tokens")):
                    number = usage.get(source)
                    if isinstance(number, int) and not isinstance(number, bool) and number >= 0:
                        self.stats[target] += number
                details = usage.get("completion_tokens_details") or {}
                reasoning = details.get("reasoning_tokens") if isinstance(details, dict) else None
                if isinstance(reasoning, int) and not isinstance(reasoning, bool) and reasoning >= 0:
                    self.stats["reasoning_tokens"] = self.stats.get("reasoning_tokens", 0) + reasoning
                else:
                    reasoning = None
                choice = data["choices"][0]
                message = choice["message"]
                self.last_response_metadata.update({
                    "requested_model": self.model, "returned_model": data.get("model"),
                    "thinking": thinking, "reasoning_effort": body.get("reasoning_effort"),
                    "max_tokens": max_tokens, "finish_reason": choice.get("finish_reason"),
                    "reasoning_tokens": reasoning, "reasoning_present": bool(message.get("reasoning_content")),
                    "json_mode": True})
                # The core stores received final text and checks completeness itself.
                return message.get("content")
            except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError):
                if not self._can_retry(attempt):
                    raise RuntimeError(f"DeepSeek connection/timeout after {attempt+1} attempts in this call") from None
                self._backoff(attempt, 'connection/timeout')
        raise RuntimeError("DeepSeek retries exhausted")

    def _can_retry(self, attempt):
        self._stop_check()
        return attempt + 1 < self.max_attempts and self.stats['requests'] < self._request_limit

    def _backoff(self, attempt, reason):
        delay = min(2 ** attempt, 20)
        self.last_response_metadata['retry_events'].append(
            {'attempt': attempt+1, 'reason': reason, 'backoff_seconds': delay})
        print(f'API请求尝试 {attempt+1}：{reason}；{delay}秒后重试。', flush=True)
        time.sleep(delay)

    def close(self):
        self._http.close()
