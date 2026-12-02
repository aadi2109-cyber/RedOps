from __future__ import annotations

import json
import logging
import os
import time
import urllib.error
import urllib.request

from redops.llm.base import CompletionOptions, CompletionResult, LLMProvider, LLMTransportError

logger = logging.getLogger(__name__)

_OPENROUTER_API_BASE = "https://openrouter.ai/api/v1"

_COST_PER_1K = {
    "anthropic/claude-sonnet-4.5": (0.003, 0.015),
    "openai/gpt-4o-mini": (0.00015, 0.0006),
}


class OpenRouterProvider(LLMProvider):
    """OpenRouter (https://openrouter.ai) provider — OpenAI-compatible chat/completions API."""

    provider_name = "openrouter"
    available_models: list[str] = []

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        max_attempts: int = 3,
        backoff_seconds: float = 3.0,
        max_wait_seconds: float = 60.0,
        sleep=time.sleep,
    ) -> None:
        self._api_key = api_key or os.environ.get("OPENROUTER_API_KEY")
        self._base_url = (base_url or _OPENROUTER_API_BASE).rstrip("/")
        self._max_attempts = max(1, max_attempts)
        self._backoff_seconds = backoff_seconds
        self._max_wait_seconds = max_wait_seconds
        self._sleep = sleep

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
        payload = self._post_with_retry(req, model)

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

    def _post_with_retry(self, req: urllib.request.Request, model: str) -> dict:
        """POST, waiting out per-minute rate limits (429) as the server asks; a spent daily
        quota or any other error is raised at once."""
        for attempt in range(1, self._max_attempts + 1):
            try:
                return self._post(req)
            except LLMTransportError as exc:
                if exc.kind != "rate_limit" or attempt >= self._max_attempts:
                    raise
                delay = exc.retry_after if exc.retry_after is not None else self._backoff_seconds * (2 ** (attempt - 1))
                if delay > self._max_wait_seconds:
                    raise  # asked to wait too long: report it instead of stalling the run
                logger.warning("OpenRouter rate limit for model %s (attempt %d/%d), retrying in %.1fs",
                               model, attempt, self._max_attempts, delay)
                self._sleep(delay)
        raise AssertionError("unreachable")  # pragma: no cover

    @staticmethod
    def _post(req: urllib.request.Request) -> dict:
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                return json.loads(resp.read().decode())
        except urllib.error.HTTPError as exc:
            body_err = exc.read().decode(errors="replace")
            if exc.code == 429:
                raise _rate_limit_error(exc, body_err) from exc
            raise RuntimeError(f"OpenRouter API error {exc.code}: {body_err[:200]}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"OpenRouter API request failed: {exc}") from exc

    def estimate_cost(self, prompt_tokens: int, completion_tokens: int, model: str) -> float:
        in_rate, out_rate = _COST_PER_1K.get(model, (0.0, 0.0))
        return round(in_rate * prompt_tokens / 1000 + out_rate * completion_tokens / 1000, 6)


def _retry_after_seconds(headers) -> float | None:
    """Seconds the server asked us to wait: Retry-After, else X-RateLimit-Reset (epoch ms)."""
    try:
        value = headers.get("Retry-After")
        if value is not None:
            return max(0.0, float(value))
        reset = headers.get("X-RateLimit-Reset")
        if reset is not None:
            return max(0.0, float(reset) / 1000.0 - time.time())
    except (TypeError, ValueError):
        pass
    return None


def _rate_limit_error(exc: urllib.error.HTTPError, body: str) -> LLMTransportError:
    retry_after = _retry_after_seconds(exc.headers or {})
    detail = " ".join(body.split())[:200]
    daily = any(word in body.lower() for word in ("per-day", "per day", "daily"))
    if daily:
        return LLMTransportError(
            "quota", f"OpenRouter daily request quota is used up (HTTP 429): {detail}", retry_after,
        )
    wait = f", retry after {retry_after:.0f}s" if retry_after is not None else ""
    return LLMTransportError(
        "rate_limit", f"OpenRouter rate limit: too many requests per minute (HTTP 429{wait}): {detail}", retry_after,
    )
