"""
budget.py — per-engagement LLM spend limits, enforced at the provider boundary.

Every billable model call in RedOps goes through a provider built by
``LLMRouter.get_provider``. The router wraps each one in ``BudgetedProvider``, so
planner ranking, CyberAgent picks, Laya/decision calls, workflow decomposition and
the local fallback all pass through the same two steps:

1. ``BudgetService.authorize`` — *before* dispatch. Refuses with ``BudgetExceeded``
   if the engagement has already reached the hard limit, or if the worst case for
   this call (prompt estimate + ``max_tokens`` at the model's price) would cross it.
2. ``BudgetService.settle`` — *after* the call, exactly once per ``complete()``:
   records provider-reported usage (or a conservative estimate if none was
   reported) in ``CostTracker``'s table, so spend survives restarts, and emits
   events for the warning threshold, the halt and each call.

Pricing policy
* Local (non-billable) providers cost ``local_usd_per_1k`` (default 0): never cloud spend.
* Known cloud models use the provider price tables, or ``model_prices`` from config.
* Models ending in ``:free`` cost nothing.
* Any other model is *unknown*: it is charged ``unknown_model_usd_per_1k`` (default
  $0.015/1k tokens, the priciest known rate) so a missing price can never make a
  call look free. The record is flagged ``price_known=False``.
Failed calls (no response) are recorded at zero cost: nothing was returned to bill.
"""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass

from redops.core.cost_tracker import CostTracker, LLMCallRecord
from redops.core.events import BUDGET_HALTED, BUDGET_WARNING, LLM_COMPLETED, Event

logger = logging.getLogger(__name__)

DEFAULT_UNKNOWN_USD_PER_1K = 0.015


class BudgetExceeded(RuntimeError):
    """The hard spend limit stopped an LLM call before it was sent."""

    def __init__(self, engagement_id: str, spent: float, limit: float, reason: str) -> None:
        super().__init__(reason)
        self.engagement_id = engagement_id
        self.spent = spent
        self.limit = limit
        self.reason = reason


@dataclass(frozen=True)
class BudgetPolicy:
    warn_at_usd: float = 3.00
    halt_at_usd: float = 5.00
    unknown_model_usd_per_1k: float = DEFAULT_UNKNOWN_USD_PER_1K
    local_usd_per_1k: float = 0.0
    model_prices: tuple = ()  # ((provider, model), (in_per_1k, out_per_1k)) pairs

    def __post_init__(self) -> None:
        if not self.halt_at_usd > 0:
            raise ValueError("halt_at_usd must be greater than 0")
        if not 0 <= self.warn_at_usd <= self.halt_at_usd:
            raise ValueError("warn_at_usd must be between 0 and halt_at_usd")
        if self.unknown_model_usd_per_1k < 0 or self.local_usd_per_1k < 0:
            raise ValueError("prices must not be negative")


def _provider_tables() -> dict[tuple[str, str], tuple[float, float]]:
    from redops.llm import anthropic_provider, nvidia_provider, openrouter_provider
    table: dict[tuple[str, str], tuple[float, float]] = {}
    for name, mod in (("anthropic", anthropic_provider), ("nvidia", nvidia_provider),
                      ("openrouter", openrouter_provider)):
        for model, rates in getattr(mod, "_COST_PER_1K", {}).items():
            table[(name, model)] = tuple(rates)
    return table


@dataclass
class CallTicket:
    engagement_id: str
    provider: str
    model: str
    billable: bool
    route: str
    prompt_est: int
    in_rate: float
    out_rate: float
    price_known: bool
    started: float


class BudgetService:
    def __init__(self, tracker: CostTracker, policy: BudgetPolicy, event_bus=None) -> None:
        self._tracker = tracker
        self.policy = policy
        self._bus = event_bus
        self._lock = threading.Lock()
        self._engagement = ""
        self._warned: set[str] = set()
        self._halted_emitted: set[str] = set()
        self._refusals: dict[str, int] = {}
        self._last_reason: dict[str, str] = {}
        self._prices = _provider_tables()
        self._prices.update(dict(policy.model_prices))

    # ── construction ────────────────────────────────────────────────────────
    @classmethod
    def from_settings(cls, settings, event_bus=None) -> "BudgetService":
        from redops.persistence import ENGAGEMENT, store_path
        return cls(CostTracker(store_path(settings, ENGAGEMENT)), cls.policy_from_settings(settings), event_bus)

    @staticmethod
    def policy_from_settings(settings) -> BudgetPolicy:
        """The effective limits for ``settings`` (no database is opened)."""
        def num(value, default):
            return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else default

        ct = getattr(settings, "cost_tracker", None)
        halt = num(getattr(ct, "halt_at_usd", None), 5.00)
        warn = num(getattr(ct, "warn_at_usd", None), 3.00)
        # Two configured ceilings exist; the stricter one wins so neither is ignored.
        routing = getattr(getattr(settings, "llm", None), "routing", None)
        cap = num(getattr(routing, "max_cloud_cost_per_engagement_usd", None), halt)
        halt = min(halt, cap)
        warn = min(warn, halt)
        prices = []
        raw = getattr(ct, "model_prices", None)
        if isinstance(raw, dict):
            for key, rates in raw.items():
                provider, _, model = str(key).partition(":")
                prices.append(((provider, model), (float(rates[0]), float(rates[-1]))))
        return BudgetPolicy(
            warn_at_usd=warn, halt_at_usd=halt,
            unknown_model_usd_per_1k=num(getattr(ct, "unknown_model_usd_per_1k", None), DEFAULT_UNKNOWN_USD_PER_1K),
            local_usd_per_1k=num(getattr(ct, "local_usd_per_1k", None), 0.0),
            model_prices=tuple(prices),
        )

    def set_engagement(self, engagement_id: str) -> None:
        self._engagement = engagement_id

    @property
    def tracker(self) -> CostTracker:
        return self._tracker

    # ── pricing ─────────────────────────────────────────────────────────────
    def price(self, provider: str, model: str, billable: bool) -> tuple[float, float, bool]:
        if not billable:
            return self.policy.local_usd_per_1k, self.policy.local_usd_per_1k, True
        if model.endswith(":free"):
            return 0.0, 0.0, True
        rates = self._prices.get((provider, model))
        if rates is not None:
            return rates[0], rates[-1], True
        u = self.policy.unknown_model_usd_per_1k
        return u, u, False

    # ── state ───────────────────────────────────────────────────────────────
    def spent(self, engagement_id: str | None = None) -> float:
        return self._tracker.get_engagement_total(engagement_id or self._engagement).total_cost_usd

    def halted(self, engagement_id: str | None = None) -> bool:
        return self.spent(engagement_id) >= self.policy.halt_at_usd

    def status(self, engagement_id: str | None = None) -> dict:
        eid = engagement_id or self._engagement
        total = self._tracker.get_engagement_total(eid)
        spent = total.total_cost_usd
        halted = spent >= self.policy.halt_at_usd
        return {
            "engagement_id": eid,
            "spent_usd": round(spent, 6),
            "warn_at_usd": self.policy.warn_at_usd,
            "halt_at_usd": self.policy.halt_at_usd,
            "remaining_usd": round(max(0.0, self.policy.halt_at_usd - spent), 6),
            "warned": spent >= self.policy.warn_at_usd,
            "halted": halted,
            "halt_reason": self._last_reason.get(eid, "hard limit reached" if halted else ""),
            "refused_calls": self._refusals.get(eid, 0),
            "calls": total.total_calls,
            "total_tokens": total.total_tokens,
        }

    # ── the two boundary steps ──────────────────────────────────────────────
    def authorize(self, provider: str, model: str, prompt: str, max_tokens: int,
                  billable: bool, route: str = "") -> CallTicket:
        eid = self._engagement
        in_rate, out_rate, known = self.price(provider, model, billable)
        prompt_est = len(prompt) // 3 + 1  # deliberately high: ~3 chars/token
        worst = (in_rate * prompt_est + out_rate * max(0, int(max_tokens))) / 1000
        with self._lock:
            spent = self.spent(eid)
            limit = self.policy.halt_at_usd
            if spent >= limit or spent + worst > limit:
                reason = (
                    f"LLM budget hard limit ${limit:.2f} reached (spent ${spent:.4f})"
                    if spent >= limit else
                    f"call could cost up to ${worst:.4f}, which would exceed the ${limit:.2f} "
                    f"hard limit (spent ${spent:.4f})"
                )
                self._refusals[eid] = self._refusals.get(eid, 0) + 1
                self._last_reason[eid] = reason
                first = eid not in self._halted_emitted
                self._halted_emitted.add(eid)
                if first:
                    logger.error("[Budget] %s", reason)
                    self._emit(BUDGET_HALTED, {**self.status(eid), "reason": reason,
                                               "provider": provider, "model": model})
                raise BudgetExceeded(eid, spent, limit, reason)
        return CallTicket(eid, provider, model, billable, route, prompt_est,
                          in_rate, out_rate, known, time.monotonic())

    def settle(self, ticket: CallTicket, result=None, error: BaseException | None = None,
               completion_text_len: int = 0) -> LLMCallRecord:
        latency = int((time.monotonic() - ticket.started) * 1000)
        if error is not None or result is None:
            p_tok = c_tok = 0
            cost = 0.0
            reason = f"{ticket.route}:failed:{type(error).__name__ if error else 'no_result'}"
            reported = True
        else:
            p_tok = int(getattr(result, "prompt_tokens", 0) or 0)
            c_tok = int(getattr(result, "completion_tokens", 0) or 0)
            reported = (p_tok + c_tok) > 0
            if not reported:  # provider gave no usage: charge the conservative estimate
                p_tok = ticket.prompt_est
                c_tok = len(getattr(result, "text", "") or "") // 3 + 1
            cost = (ticket.in_rate * p_tok + ticket.out_rate * c_tok) / 1000
            reason = f"{ticket.route}:{'priced' if ticket.price_known else 'unknown_price'}" \
                     f"{'' if reported else ':usage_estimated'}"
        record = LLMCallRecord(
            engagement_id=ticket.engagement_id, phase="", task_type=ticket.route,
            provider=ticket.provider, model=ticket.model,
            prompt_tokens=p_tok, completion_tokens=c_tok, total_tokens=p_tok + c_tok,
            latency_ms=latency, estimated_cost_usd=round(cost, 8), routing_reason=reason,
        )
        with self._lock:
            self._tracker.record(record)
            spent = self.spent(ticket.engagement_id)
            warn_now = (spent >= self.policy.warn_at_usd and ticket.engagement_id not in self._warned
                        and self.policy.warn_at_usd > 0)
            if warn_now:
                self._warned.add(ticket.engagement_id)
        self._emit(LLM_COMPLETED, {
            "provider": ticket.provider, "model": ticket.model, "task_type": ticket.route,
            "prompt_tokens": p_tok, "completion_tokens": c_tok, "total_tokens": p_tok + c_tok,
            "latency_ms": latency, "estimated_cost_usd": record.estimated_cost_usd,
            "price_known": ticket.price_known, "billable": ticket.billable,
            # a failed call says why, so the operator sees the cause, not "call done"
            **({"error": _error_text(error)} if error is not None or result is None else {}),
        }, ticket.engagement_id)
        if warn_now:
            logger.warning("[Budget] warning threshold $%.2f reached (spent $%.4f)",
                           self.policy.warn_at_usd, spent)
            self._emit(BUDGET_WARNING, self.status(ticket.engagement_id), ticket.engagement_id)
        return record

    def _emit(self, type_: str, payload: dict, engagement_id: str | None = None) -> None:
        if self._bus is None:
            return
        try:
            self._bus.publish(Event(type=type_, engagement_id=engagement_id or self._engagement,
                                    publisher="budget", payload=payload))
        except Exception:  # events must never break the call path
            logger.exception("[Budget] failed to publish %s", type_)

    def close(self) -> None:
        self._tracker.close()


class BudgetedProvider:
    """Wraps an LLM provider so every ``complete`` is authorized, then accounted once."""

    def __init__(self, inner, budget: BudgetService, billable: bool, route: str = "") -> None:
        self._inner = inner
        self._budget = budget
        self._billable = billable
        self._route = route

    def complete(self, prompt, model, options):
        ticket = self._budget.authorize(
            getattr(self._inner, "provider_name", "unknown"), str(model), prompt,
            getattr(options, "max_tokens", 1000), self._billable, self._route,
        )
        try:
            result = self._inner.complete(prompt, model, options)
        except BaseException as exc:
            self._budget.settle(ticket, error=exc)
            raise
        self._budget.settle(ticket, result=result)
        return result

    def __getattr__(self, name):
        return getattr(self._inner, name)


def _error_text(error: BaseException | None) -> str:
    if error is None:
        return "no result"
    msg = str(error).strip()
    return f"{type(error).__name__}: {msg}"[:200] if msg else type(error).__name__
