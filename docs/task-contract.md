# Task contract and loop guardrails

Both agent paths (the graph `Planner` via `AgentLoop`, and `CyberAgent`) build tasks
through `Planner._make_task` and run them through `ExecutionEngine.execute_task`.
`redops/core/task_contract.py` holds the rules they share.

## What the LLM may supply
Tool parameters only, from a per-capability allowlist (`LLM_OPTION_KEYS`). Anything
else is rejected, not silently dropped:

- unknown or extra keys, wrong value types, oversized values;
- authority keys (scope, target, engagement id, approval/gate state, policy, opsec,
  provider/privacy, timeouts, budgets, iteration limits), flagged as authority attempts.

`CyberAgent` treats a rejected proposal as a failed pick (three in a row end the
objective). The graph planner drops the suggestion and uses its own data-derived options.
`engagement_id` is set by the planner on every task, never by LLM output.

## Engine entry check
`ExecutionEngine` calls `validate_task` first: known capability, phase matches the
capability, non-empty target, well-formed options, no authority keys, `engagement_id`
consistent. Failure returns status `invalid_task` and publishes `TASK_FAILED` with
`authority_attempt`. This is shape validation only. Scope, ports, opsec, prerequisites
and gates remain decided by `PolicyEngine` (ADR-0001), identically for both paths.

## Loop guardrails (`LoopGuard`)
- Tool-call ceiling: `planner.max_tool_calls` (default 100) for the graph loop,
  `_MAX_TOOL_CALLS` (40, prerequisites included) per CyberAgent objective.
- Iteration ceiling: `planner.max_loop_iterations` / `_MAX_ITERATIONS`.
- Duplicate detection: identical capability + target + options is never run twice in one
  loop, whatever the first outcome was. A gate-declined capability that the planner keeps
  re-offering now stops the loop (`AgentLoop.stop_reason`) instead of running to the ceiling.
  A task blocked on a prerequisite is un-counted so its post-prerequisite retry is allowed.
