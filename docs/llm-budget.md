# LLM budget enforcement

`redops/core/budget.py`. One `BudgetService` per runtime, created by the orchestrator and
injected into `LLMRouter`. Every provider from `LLMRouter.get_provider` (planner ranking,
CyberAgent, Laya/decision engine, workflow decomposition, local fallback) is a
`BudgetedProvider`, so there is one choke point.

**Before each call:** refused with `BudgetExceeded` if spend has reached the hard limit,
or if the worst case for this call (prompt estimate + `max_tokens` at the model's price)
would cross it. **After each call:** exactly one `llm_call_records` row (provider-reported
usage; a conservative estimate if none), an `LLMCompleted` event, and `BudgetWarning` the
first time spend crosses the warning threshold. The first refusal emits `BudgetHalted`.
These events go to the audit ledger like every other event. Spend is read back from the
database, so it survives restarts.

**Limits (config):** `cost_tracker.warn_at_usd` / `halt_at_usd`, and
`llm.routing.max_cloud_cost_per_engagement_usd`; the stricter hard limit applies. Invalid
values (halt <= 0, warn > halt) fail at startup.

**Pricing:** local/decision providers cost `cost_tracker.local_usd_per_1k` (default 0) and
are never cloud spend. `:free` models cost 0. Known models use the provider tables or
`cost_tracker.model_prices` (`{"provider:model": [in_per_1k, out_per_1k]}`). Any other cloud
model is charged `unknown_model_usd_per_1k` (default 0.015) so a missing price never
means free. A call that raised is recorded at zero cost.

**Behavior on halt:** CyberAgent stops its objective immediately and `is_available()` turns
false, so the engagement falls back to the graph planner (which degrades to natural
capability order). The run summary has `summary["budget"]` (spent, remaining, halted,
reason, refused calls) and the CLI prints a warning.
