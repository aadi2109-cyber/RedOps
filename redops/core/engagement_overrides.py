"""
engagement_overrides.py — operator choices the TUI/CLI applies to one engagement.

Same shape as ``context_control.py``: held in memory, keyed by ``engagement_id``, because
only one engagement runs at a time in this process. Two independent stores:

* tool pins — ``{capability_id: tool_id}``. The operator's pin always wins over the model's
  own ``"use"`` proposal for that capability (``cyber_agent.py`` reads this before honoring
  ``choice.get("use")``); the override is noted in the ``tool_pinned`` audit event.
* the seed cookie — a session cookie the operator already has, used to fill
  ``exploitation``/``xss_exploitation``'s ``cookie`` option only when the model's own proposal
  doesn't supply one. It is merged into the local options dict right before execution and is
  never put anywhere that reaches the model's own context (no echo in ``_describe_result``,
  no feedback text); separately, ``cookie`` is already a sensitive key in ``redaction.py``, so
  every path that reaches the audit ledger or the report already redacts it.
"""
from __future__ import annotations

import threading

_lock = threading.Lock()
_tool_pins: dict[str, dict[str, str]] = {}
_seed_cookies: dict[str, str] = {}


# ── tool pins ────────────────────────────────────────────────────────────────

def set_tool_pins(engagement_id: str, pins: dict[str, str]) -> None:
    with _lock:
        if pins:
            _tool_pins[engagement_id] = dict(pins)
        else:
            _tool_pins.pop(engagement_id, None)


def get_tool_pins(engagement_id: str) -> dict[str, str]:
    with _lock:
        return dict(_tool_pins.get(engagement_id, {}))


def clear_tool_pins(engagement_id: str) -> None:
    with _lock:
        _tool_pins.pop(engagement_id, None)


# ── seed cookie ──────────────────────────────────────────────────────────────

def set_seed_cookie(engagement_id: str, cookie: str) -> None:
    with _lock:
        if cookie:
            _seed_cookies[engagement_id] = cookie
        else:
            _seed_cookies.pop(engagement_id, None)


def get_seed_cookie(engagement_id: str) -> str | None:
    with _lock:
        return _seed_cookies.get(engagement_id)


def clear_seed_cookie(engagement_id: str) -> None:
    with _lock:
        _seed_cookies.pop(engagement_id, None)


def clear_all(engagement_id: str) -> None:
    """Forget every override for ``engagement_id``, e.g. once its run has finished."""
    clear_tool_pins(engagement_id)
    clear_seed_cookie(engagement_id)
