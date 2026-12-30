"""
context_control.py — a context budget the operator changed while a run is going.

The agent rebuilds its planning context every iteration and asks here first, so a new
number applies from the next iteration. It changes only how much finding data the model is
shown; scope, approvals and limits are never read from here. Held in memory per engagement
(the audit ledger records every change).
"""
from __future__ import annotations

import threading

_lock = threading.Lock()
_overrides: dict[str, int] = {}


def set_override(engagement_id: str, tokens: int) -> None:
    with _lock:
        _overrides[engagement_id] = int(tokens)


def get_override(engagement_id: str) -> int | None:
    with _lock:
        return _overrides.get(engagement_id)


def clear_override(engagement_id: str) -> None:
    with _lock:
        _overrides.pop(engagement_id, None)
