from __future__ import annotations

import hashlib
import time
from typing import Any

from redops.llm.base import CompletionOptions, CompletionResult, LLMProvider


class MockFixtureMissing(Exception):
    def __init__(self, task_type: str, prompt_hash: str) -> None:
        self.task_type = task_type
        self.prompt_hash = prompt_hash
        super().__init__(f"No mock fixture for task_type={task_type!r} prompt_hash={prompt_hash!r}")


class MockProvider(LLMProvider):
    provider_name = "mock"
    available_models = ["mock-model"]

    def __init__(self, fixtures: dict[tuple[str, str], str] | None = None) -> None:
        self._fixtures: dict[tuple[str, str], str] = fixtures or {}

    def add_fixture(self, task_type: str, prompt_hash_prefix: str, response: str) -> None:
        self._fixtures[(task_type, prompt_hash_prefix)] = response

    def is_available(self) -> bool:
        return True

    def complete(self, prompt: str, model: str, options: CompletionOptions) -> CompletionResult:
        prompt_hash = hashlib.sha256(prompt.encode()).hexdigest()[:8]
        task_type = model  # caller should pass task_type as model for mock
        key = (task_type, prompt_hash)
        if key not in self._fixtures:
            raise MockFixtureMissing(task_type, prompt_hash)
        text = self._fixtures[key]
        token_est = len(prompt.split())
        return CompletionResult(
            text=text,
            prompt_tokens=token_est,
            completion_tokens=len(text.split()),
            model=model,
            provider=self.provider_name,
            latency_ms=1,
        )

    def estimate_cost(self, prompt_tokens: int, completion_tokens: int, model: str) -> float:
        return 0.0
