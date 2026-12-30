"""
model_profile.py — how much a model can read, and how much of it RedOps spends on context.

``profile_for`` answers "what is this model's context window?" in this order:
1. the operator's ``model_context_windows`` setting (exact model name),
2. the table below, which lists only models whose window was read from the provider's own
   documentation (a wrong number here means a prompt the provider rejects, so unknown models are
   not guessed),
3. for a local server (Ollama), the ``local_context_tokens`` setting, because the usable window is
   whatever context length the server was started with, not the model's maximum,
4. a conservative default.

``planning_budget`` then turns the window into the number of tokens the planning context may use.
"""
from __future__ import annotations

from dataclasses import dataclass

DEFAULT_WINDOW = 8192
DEFAULT_LOCAL_WINDOW = 4096          # Ollama's default context length on a GPU with under 24 GiB of VRAM

# Context window and max output, from https://platform.claude.com/docs/en/models/overview
# (read 2026-12-29). Matched on the model name's prefix, longest first.
_KNOWN: tuple[tuple[str, int, int], ...] = (
    ("claude-sonnet-4-6", 1_000_000, 128_000),
    ("claude-opus-4-7", 1_000_000, 128_000),
    ("claude-opus-4-6", 1_000_000, 128_000),
    ("claude-haiku-4-5", 200_000, 64_000),
    ("claude-sonnet-4-5", 200_000, 64_000),
)

SAFETY_MARGIN = 0.10      # of the window, never planned into
MIN_BUDGET = 256          # below this a planning context says nothing useful
BUDGET_FLOOR = 2_000      # the share is never planned below this when the window allows it
BUDGET_CEILING = 32_000   # more context than this makes tool choice slower and dearer, not better
DEFAULT_SHARE = 0.25


@dataclass(frozen=True)
class ModelProfile:
    model: str
    context_window: int
    max_output: int | None
    source: str          # "setting" | "table" | "local setting" | "default"


def _positive_int(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def profile_for(model: str, settings=None, *, local: bool = False) -> ModelProfile:
    model = str(model or "")
    overrides = getattr(settings, "model_context_windows", None)
    if isinstance(overrides, dict) and _positive_int(overrides.get(model)):
        return ModelProfile(model, overrides[model], None, "setting")
    for prefix, window, max_output in sorted(_KNOWN, key=lambda row: -len(row[0])):
        if model.startswith(prefix):
            return ModelProfile(model, window, max_output, "table")
    if local:
        window = _positive_int(getattr(settings, "local_context_tokens", None)) or DEFAULT_LOCAL_WINDOW
        return ModelProfile(model, window, None, "local setting")
    return ModelProfile(model, DEFAULT_WINDOW, None, "default")


@dataclass(frozen=True)
class ContextBudget:
    tokens: int              # what the planning context may use
    window: int
    available: int           # window minus reply, fixed prompt and margin
    constrained: bool        # the window leaves less than the floor: the model is short of room
    reason: str


def planning_budget(
    window: int, *, reply_tokens: int, fixed_prompt_tokens: int,
    share: float = DEFAULT_SHARE, override: int | None = None,
) -> ContextBudget:
    """Tokens the planning context may use for one call.

    available = window - reply - fixed prompt - 10% of the window. The default target is
    ``share`` of the window clamped to [BUDGET_FLOOR, BUDGET_CEILING]; an operator override
    replaces the target. Either way the result never exceeds ``available``.
    """
    available = max(0, window - reply_tokens - fixed_prompt_tokens - int(window * SAFETY_MARGIN))
    if override is not None:
        target, why = max(MIN_BUDGET, override), f"operator budget {override}"
    else:
        share = share if 0.01 <= share <= 0.9 else DEFAULT_SHARE
        target = min(BUDGET_CEILING, max(BUDGET_FLOOR, int(window * share)))
        why = f"{int(share * 100)}% of the window, between {BUDGET_FLOOR} and {BUDGET_CEILING}"
    tokens = min(target, available)
    constrained = available < min(target, BUDGET_FLOOR) or tokens < MIN_BUDGET
    tokens = max(tokens, MIN_BUDGET) if available >= MIN_BUDGET else available
    return ContextBudget(tokens, window, available, constrained, why if tokens == target else f"{why}, limited by room")
