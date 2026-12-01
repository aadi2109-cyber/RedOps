# 05 — Wire engagement cost limits into the active LLM call path

Status: claimed
Agent: LLM & Budget Agent
Priority: P1
Type: task
Blocked by: none

## Context
The snapshot contains `redops/core/cost_tracker.py`, cost-related settings in `redops/config/settings.py`, and provider routing in `redops/core/llm_router.py`. The review of this snapshot did not establish that the tracker is instantiated and consulted before every billable provider call.

## Work
- Trace all active LLM call paths, including planner, CyberAgent, and provider retries.
- Instantiate a per-engagement budget service in the runtime and inject it into the router/provider boundary.
- Estimate or obtain cost for each call and persist the usage record.
- Check the hard limit before dispatching the next paid/cloud call; do not rely only on post-call accounting.
- Implement warning threshold and hard-stop behavior from configuration.
- Define behavior for unknown model pricing and provider-reported usage; fail closed or apply a documented conservative policy.
- Expose spend, remaining budget, and halt reason to operator events/UI.
- Ensure local providers are handled according to configured policy and are not incorrectly charged as cloud spend.

## Acceptance criteria
- Mock-provider tests prove warning threshold behavior and hard halt before an over-budget call.
- Every call path is accounted for exactly once, including retries.
- Engagement usage survives restart.
- Budget halt is visible and auditable.
- No configured limit is silently ignored.

## Likely files
`redops/core/cost_tracker.py`, `redops/config/settings.py`, `redops/core/llm_router.py`, `redops/runtime.py`, agent/planner call sites, tests.

## Dependencies
Coordinate persistence with Ticket 07 and UI events with Ticket 10.


## Comments

### Progress (claude)
- `redops/core/budget.py` (`BudgetService`, `BudgetedProvider`); router wraps every provider; orchestrator/runtime wire it; events `BudgetWarning`/`BudgetHalted` audited; `summary["budget"]` + CLI line.
- Tests `tests/test_budget.py`; docs `docs/llm-budget.md`.
- Not done: TUI budget view (ticket 10); phase/task_type attribution on records; reservation for concurrent in-flight calls (the pre-check uses recorded spend only).
