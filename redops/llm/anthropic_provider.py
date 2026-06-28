from __future__ import annotations

import os
import time

from redops.llm.base import CompletionOptions, CompletionResult, LLMProvider

_COST_PER_1K = {
    "claude-sonnet-4-6": (0.003, 0.015),
    "claude-opus-4-7": (0.015, 0.075),
}


class AnthropicProvider(LLMProvider):
    provider_name = "anthropic"
    available_models = ["claude-sonnet-4-6", "claude-opus-4-7", "claude-haiku-4-5-20251001"]

    def __init__(self, api_key: str | None = None) -> None:
        self._api_key = api_key or os.environ.get("ANTHROPIC_API_KEY")

    def is_available(self) -> bool:
        return bool(self._api_key)

    def complete(self, prompt: str, model: str, options: CompletionOptions) -> CompletionResult:
        if not self._api_key:
            raise RuntimeError("Anthropic API key is not configured.")
        from anthropic import Anthropic
        client = Anthropic(api_key=self._api_key)
        messages = [{"role": "user", "content": prompt}]
        kwargs: dict = {"model": model, "max_tokens": options.max_tokens, "messages": messages}
        if options.system_prompt:
            kwargs["system"] = options.system_prompt
        start = time.monotonic()
        response = client.messages.create(**kwargs)
        latency_ms = int((time.monotonic() - start) * 1000)
        text = "".join(b.text for b in response.content if getattr(b, "type", None) == "text")
        return CompletionResult(
            text=text,
            prompt_tokens=response.usage.input_tokens,
            completion_tokens=response.usage.output_tokens,
            model=model,
            provider=self.provider_name,
            latency_ms=latency_ms,
        )

    def estimate_cost(self, prompt_tokens: int, completion_tokens: int, model: str) -> float:
        in_rate, out_rate = _COST_PER_1K.get(model, (0.003, 0.015))
        return round(in_rate * prompt_tokens / 1000 + out_rate * completion_tokens / 1000, 6)
