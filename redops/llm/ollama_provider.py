from __future__ import annotations

import json
import time
from urllib.error import URLError
from urllib.request import Request, urlopen

from redops.llm.base import CompletionOptions, CompletionResult, LLMProvider


class OllamaProvider(LLMProvider):
    provider_name = "ollama"
    available_models: list[str] = []

    def __init__(self, base_url: str = "http://host.docker.internal:11434", api_key: str | None = None) -> None:
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        return headers

    def is_available(self) -> bool:
        try:
            req = Request(f"{self._base_url}/api/tags", headers=self._headers())
            with urlopen(req, timeout=3):
                return True
        except Exception:
            return False

    def complete(self, prompt: str, model: str, options: CompletionOptions) -> CompletionResult:
        body = json.dumps({"model": model, "prompt": prompt, "stream": False}).encode()
        req = Request(
            f"{self._base_url}/api/generate",
            data=body,
            headers=self._headers(),
            method="POST",
        )
        start = time.monotonic()
        try:
            with urlopen(req, timeout=120) as resp:
                payload = json.loads(resp.read().decode())
        except URLError as exc:
            raise RuntimeError(f"Ollama request failed: {exc}") from exc
        latency_ms = int((time.monotonic() - start) * 1000)
        text = str(payload.get("response", ""))
        prompt_tokens = payload.get("prompt_eval_count", len(prompt.split()))
        completion_tokens = payload.get("eval_count", len(text.split()))
        return CompletionResult(
            text=text,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            model=model,
            provider=self.provider_name,
            latency_ms=latency_ms,
        )

    def estimate_cost(self, prompt_tokens: int, completion_tokens: int, model: str) -> float:
        return 0.0
