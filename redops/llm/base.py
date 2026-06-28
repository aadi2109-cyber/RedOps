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
