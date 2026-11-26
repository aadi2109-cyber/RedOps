from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request

from redops.llm.base import CompletionOptions, CompletionResult, LLMProvider

_OPENROUTER_API_BASE = "https://openrouter.ai/api/v1"

_COST_PER_1K = {
    "anthropic/claude-sonnet-4.5": (0.003, 0.015),
    "openai/gpt-4o-mini": (0.00015, 0.0006),
}


class OpenRouterProvider(LLMProvider):
    """OpenRouter (https://openrouter.ai) provider — OpenAI-compatible chat/completions API."""

    provider_name = "openrouter"
    available_models: list[str] = []

    def __init__(self, api_key: str | None = None, base_url: str | None = None) -> None:
        self._api_key = api_key or os.environ.get("OPENROUTER_API_KEY")
        self._base_url = (base_url or _OPENROUTER_API_BASE).rstrip("/")

    def is_available(self) -> bool:
        return bool(self._api_key)

    def complete(self, prompt: str, model: str, options: CompletionOptions) -> CompletionResult:
        if not self._api_key:
            raise RuntimeError("OpenRouter API key not configured (OPENROUTER_API_KEY or settings.openrouter_api_key).")

        messages = []
        if options.system_prompt:
            messages.append({"role": "system", "content": options.system_prompt})
        messages.append({"role": "user", "content": prompt})

        body = json.dumps({
            "model": model,
            "messages": messages,
            "max_tokens": options.max_tokens,
            "temperature": options.temperature,
        }).encode()

        req = urllib.request.Request(
            f"{self._base_url}/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._api_key}",
            },
            method="POST",
        )

        start = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                payload = json.loads(resp.read().decode())
        except urllib.error.HTTPError as exc:
            body_err = exc.read().decode(errors="replace")
            raise RuntimeError(f"OpenRouter API error {exc.code}: {body_err[:200]}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"OpenRouter API request failed: {exc}") from exc

        latency_ms = int((time.monotonic() - start) * 1000)
        choice = payload.get("choices", [{}])[0]
        message = choice.get("message", {}) or {}
        # Reasoning models can return content=None (explicitly, not just absent) while
        # they're still "thinking" — especially if max_tokens cuts them off mid-reasoning.
        text = message.get("content") or ""
        usage = payload.get("usage", {})
        return CompletionResult(
            text=text,
            prompt_tokens=usage.get("prompt_tokens", len(prompt.split())),
            completion_tokens=usage.get("completion_tokens", len(text.split())),
            model=model,
            provider=self.provider_name,
            latency_ms=latency_ms,
        )

    def estimate_cost(self, prompt_tokens: int, completion_tokens: int, model: str) -> float:
        in_rate, out_rate = _COST_PER_1K.get(model, (0.0, 0.0))
        return round(in_rate * prompt_tokens / 1000 + out_rate * completion_tokens / 1000, 6)
