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
DEFAULT_LOCAL_WINDOW = 32768         # what Ollama uses at 24 to 48 GiB of VRAM; sent to the server as num_ctx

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


# ── limits for an operator-chosen budget ───────────────────────────────────

DEFAULT_REPLY_TOKENS = 1200       # what the agent asks the model to leave for its reply
FIXED_PROMPT_ESTIMATE = 1500      # the rules, tool list and goal: measured per call, estimated for a form


def effective_profile(settings=None) -> ModelProfile:
    """The window a prompt must fit: the cloud model's, or the local fallback's when the run may
    fall back to it (a prompt built for the larger window would not fit the smaller)."""
    def text(name: str, default: str) -> str:
        value = getattr(settings, name, default)
        return value if isinstance(value, str) else default

    cloud = profile_for(text("cloud_model", ""), settings)
    if text("llm_cloud_fallback_policy", "warn_and_fallback") != "warn_and_fallback":
        return cloud
    local = profile_for(text("local_reasoning_model", ""), settings, local=True)
    return min(cloud, local, key=lambda p: p.context_window)


@dataclass(frozen=True)
class ContextLimits:
    """What an operator may choose for the planning-context budget with the current settings."""
    model: str
    window: int
    source: str
    floor: int
    ceiling: int
    default: int              # the automatic budget (no operator choice)
    limited_by: str = "the model"   # whose window sets the range: the model, or the local fallback

    def to_dict(self) -> dict:
        return {"model": self.model, "window": self.window, "window_source": self.source,
                "floor": self.floor, "ceiling": self.ceiling, "default": self.default,
                "limited_by": self.limited_by}


def context_limits(settings=None) -> ContextLimits:
    """Lowest and highest budget the window allows, and the automatic one. The highest budget
    leaves room for the reply, an estimated fixed prompt and the safety margin."""
    profile = effective_profile(settings)
    window = profile.context_window
    ceiling = max(MIN_BUDGET, window - DEFAULT_REPLY_TOKENS - FIXED_PROMPT_ESTIMATE - int(window * SAFETY_MARGIN))
    share = getattr(settings, "context_share", DEFAULT_SHARE)
    share = share if isinstance(share, float) else DEFAULT_SHARE
    auto = planning_budget(window, reply_tokens=DEFAULT_REPLY_TOKENS, fixed_prompt_tokens=FIXED_PROMPT_ESTIMATE,
                           share=share)
    return ContextLimits(profile.model, window, profile.source, min(BUDGET_FLOOR, ceiling), ceiling, auto.tokens,
                         "the local fallback model" if profile.source == "local setting" else "the model")


def clamp_budget(tokens: int, limits: ContextLimits) -> int:
    """Keep an operator's number inside what the window allows."""
    return max(limits.floor, min(limits.ceiling, int(tokens)))
