"""
tokens.py — one place to count tokens, so the context builder and the budget agree.

The default counter is an estimate and deliberately errs high (about 3 characters per token;
English and code average closer to 4), so a prompt built to this count is unlikely to be cut by
the provider. A real tokenizer can be plugged in with ``set_token_counter`` without touching any
caller; nothing here needs a third-party package.
"""
from __future__ import annotations

import math
from typing import Protocol

CHARS_PER_TOKEN_ESTIMATE = 3


class TokenCounter(Protocol):
    def count(self, text: str) -> int: ...


class EstimatingCounter:
    """Conservative character-based estimate."""

    def count(self, text: str) -> int:
        return math.ceil(len(text) / CHARS_PER_TOKEN_ESTIMATE) if text else 0


_counter: TokenCounter = EstimatingCounter()


def get_token_counter() -> TokenCounter:
    return _counter


def set_token_counter(counter: TokenCounter | None) -> None:
    """Install a tokenizer-backed counter, or ``None`` to go back to the estimate."""
    global _counter
    _counter = counter or EstimatingCounter()


def count_tokens(text: str) -> int:
    return _counter.count(text)
