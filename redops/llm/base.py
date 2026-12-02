from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass
class CompletionOptions:
    max_tokens: int = 1000
    temperature: float = 0.2
    system_prompt: str | None = None


@dataclass
class CompletionResult:
    text: str
    prompt_tokens: int
    completion_tokens: int
    model: str
    provider: str
    latency_ms: int


class LLMProvider(ABC):
    provider_name: str
    available_models: list[str]

    @abstractmethod
    def complete(self, prompt: str, model: str, options: CompletionOptions) -> CompletionResult: ...

    @abstractmethod
    def is_available(self) -> bool: ...

    @abstractmethod
    def estimate_cost(self, prompt_tokens: int, completion_tokens: int, model: str) -> float: ...


class LLMTransportError(RuntimeError):
    """A provider call failed before a usable response arrived.

    ``kind`` is one of ``dns`` (name resolution), ``connect`` (refused or
    unreachable), ``timeout``, ``http`` (non-2xx), ``rate_limit`` (HTTP 429: too many
    requests per minute), ``quota`` (HTTP 429: a daily or account cap is spent; waiting
    a minute will not help) or ``transport`` (other).
    Only ``dns``, ``connect`` and ``timeout`` are transient and retryable here;
    ``rate_limit`` is retried by the provider itself, after the server's Retry-After.
    ``retry_after`` is the wait in seconds the server asked for, when it said.
    """

    RETRYABLE_KINDS = frozenset({"dns", "connect", "timeout"})

    def __init__(self, kind: str, message: str, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.kind = kind
        self.retry_after = retry_after

    @property
    def retryable(self) -> bool:
        return self.kind in self.RETRYABLE_KINDS
