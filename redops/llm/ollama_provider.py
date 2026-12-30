from __future__ import annotations

import json
import logging
import socket
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from redops.llm.base import CompletionOptions, CompletionResult, LLMProvider, LLMTransportError

logger = logging.getLogger(__name__)


def _classify_network_error(reason: BaseException) -> str:
    # gaierror is an OSError subclass, so the specific cases must come first.
    if isinstance(reason, socket.gaierror):
        return "dns"
    if isinstance(reason, TimeoutError):  # socket.timeout is an alias on py3.10+
        return "timeout"
    if isinstance(reason, OSError):
        return "connect"
    return "transport"


class OllamaProvider(LLMProvider):
    provider_name = "ollama"
    available_models: list[str] = []

    def __init__(
        self,
        base_url: str = "http://localhost:11434",
        api_key: str | None = None,
        max_attempts: int = 3,
        backoff_seconds: float = 1.0,
        sleep=time.sleep,
        num_ctx: int | None = None,
    ) -> None:
        # Context length to ask the server for on every request (options.num_ctx). Without it the server
        # uses its own default (4096 below 24 GiB of VRAM), which would silently cut a longer prompt.
        self._num_ctx = num_ctx if isinstance(num_ctx, int) and not isinstance(num_ctx, bool) and num_ctx > 0 else None
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._max_attempts = max(1, max_attempts)
        self._backoff_seconds = backoff_seconds
        self._sleep = sleep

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
        request: dict = {"model": model, "prompt": prompt, "stream": False}
        if self._num_ctx:
            request["options"] = {"num_ctx": self._num_ctx}
        body = json.dumps(request).encode()
        req = Request(
            f"{self._base_url}/api/generate",
            data=body,
            headers=self._headers(),
            method="POST",
        )
        start = time.monotonic()
        payload = self._post_with_retry(req, model)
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

    def _post_with_retry(self, req: Request, model: str) -> dict:
        for attempt in range(1, self._max_attempts + 1):
            try:
                return self._post(req)
            except LLMTransportError as exc:
                if not exc.retryable or attempt >= self._max_attempts:
                    raise
                delay = self._backoff_seconds * (2 ** (attempt - 1))
                logger.warning(
                    "Ollama %s error for model %s (attempt %d/%d), retrying in %.1fs: %s",
                    exc.kind, model, attempt, self._max_attempts, delay, exc,
                )
                self._sleep(delay)
        raise AssertionError("unreachable")  # pragma: no cover

    @staticmethod
    def _post(req: Request) -> dict:
        try:
            with urlopen(req, timeout=120) as resp:
                return json.loads(resp.read().decode())
        except HTTPError as exc:
            raise LLMTransportError("http", f"Ollama request failed: HTTP {exc.code} {exc.reason}") from exc
        except OSError as exc:  # URLError and raw socket timeouts are both OSErrors
            reason = exc.reason if isinstance(exc, URLError) else exc
            kind = _classify_network_error(reason if isinstance(reason, BaseException) else exc)
            raise LLMTransportError(kind, f"Ollama request failed: {exc}") from exc

    def estimate_cost(self, prompt_tokens: int, completion_tokens: int, model: str) -> float:
        return 0.0
