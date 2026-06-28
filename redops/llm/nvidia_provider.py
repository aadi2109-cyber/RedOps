from __future__ import annotations

import json
import os
import time
import urllib.request

from redops.llm.base import CompletionOptions, CompletionResult, LLMProvider

_NVIDIA_API_BASE = "https://integrate.api.nvidia.com/v1"

_COST_PER_1K = {
    "nvidia/llama-3.1-nemotron-ultra-253b-v1": (0.001, 0.004),
}


class NvidiaProvider(LLMProvider):
    """NVIDIA NIM API provider (OpenAI-compatible endpoint)."""

    provider_name = "nvidia"
    available_models = ["nvidia/llama-3.1-nemotron-ultra-253b-v1"]

    def __init__(self, api_key: str | None = None) -> None:
        self._api_key = api_key or os.environ.get("NVIDIA_API_KEY")

    def is_available(self) -> bool:
        return bool(self._api_key)

    def complete(self, prompt: str, model: str, options: CompletionOptions) -> CompletionResult:
        if not self._api_key:
            raise RuntimeError("NVIDIA API key not configured (NVIDIA_API_KEY or settings.nvidia_api_key).")

        body = json.dumps({
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": options.max_tokens,
            "temperature": options.temperature,
        }).encode()

        req = urllib.request.Request(
            f"{_NVIDIA_API_BASE}/chat/completions",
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
            raise RuntimeError(f"NVIDIA API error {exc.code}: {body_err[:200]}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"NVIDIA API request failed: {exc}") from exc

        latency_ms = int((time.monotonic() - start) * 1000)
        choice = payload.get("choices", [{}])[0]
        text = choice.get("message", {}).get("content", "")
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
        in_rate, out_rate = _COST_PER_1K.get(model, (0.001, 0.004))
        return round(in_rate * prompt_tokens / 1000 + out_rate * completion_tokens / 1000, 6)
