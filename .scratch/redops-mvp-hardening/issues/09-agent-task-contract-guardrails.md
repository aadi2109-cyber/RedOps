# 09 — Constrain agent proposals through one validated task contract

Status: claimed
Agent: LLM & Budget Agent
Priority: P1
Type: task
Blocked by: none

## Context
The repository has planner and CyberAgent paths. ADR-0001 requires a single policy enforcement point. Both paths must create equivalent tasks and must not gain authority to modify scope or bypass policy.

## Work
- Define one typed task contract for all planner/agent-produced work.
- Validate capability, target, target type, options, phase, and declared effects before execution.
- Ensure only trusted engagement configuration can set or change scope.
- Ensure LLM output cannot modify policy, approval state, provider privacy settings, or execution limits.
- Add planning iteration/tool-call ceilings and loop/duplicate-task detection.
- Keep policy authorization in the execution engine; planner-side filtering is advisory only.
- Add parity tests for graph planner and CyberAgent task proposals.

## Acceptance criteria
- Both agent paths submit the same task schema to the same execution entry point.
- Malformed or extra fields are rejected.
- Agent-generated content cannot alter scope or approval state.
- Iteration and tool-call limits stop runaway loops.
- Policy decisions are identical for equivalent tasks from both paths.

## Likely files
`redops/core/planner.py`, `cyber_agent.py`, `agent_loop.py`, `capability.py`, `execution_engine.py`, `option_schemas.py`, tests.

## Dependencies
Coordinate with Tickets 01, 02, and 03.


## Comments

### Progress (claude)
- `redops/core/task_contract.py`: LLM option allowlist, `validate_task` (engine entry, status `invalid_task`), `LoopGuard`.
- Planner `_make_task` validates LLM options for both paths and always sets `engagement_id`; graph path drops invalid suggestions, CyberAgent rejects them.
- CyberAgent and AgentLoop use `LoopGuard` (tool-call ceiling, duplicate detection); `planner.max_tool_calls` added.
- Tests: `tests/test_task_contract.py` (parity, rejection, ceilings, duplicate/gate-decline loop). Docs: `docs/task-contract.md`.
- Not done: planner-side filtering stays advisory; no per-capability declared-effects field yet.
