# 10 — Expose execution plan, approval, budget, and degraded states to operators

Status: claimed
Agent: Integration Lead
Priority: P2
Type: task
Blocked by: none

## Context
The CLI/TUI should make the actual scope and effects of a runbook clear before execution and show reliable lifecycle state during execution.

## Work
- Add a preflight/plan preview showing authorized targets, effective hosts/ports, selected runbook phases, active/passive behavior, and approval gates.
- Require explicit operator confirmation for active probes according to policy.
- Display task state, partial failures, cancellations, budget status, and audit health.
- Ensure event payloads are structured and consistent across CLI/TUI.
- Avoid claiming a scan is complete when adapters report partial/failed outcomes.

## Acceptance criteria
- Operator can inspect the plan before any active operation starts.
- Approval decision is tied to engagement/task and recorded.
- TUI/CLI distinguish success, zero findings, partial, failed, timed out, and cancelled.
- Budget halt and audit-degraded conditions are visible.
- UI tests cover preflight and state transitions.

## Likely files
`redops/main.py`, `redops/tui/app.py`, `redops/tui/state.py`, runtime, event definitions, runbooks, tests.

## Dependencies
Tickets 03, 04, 05, and 08.


## Comments

## Progress notes
- Delivered: `redops/preflight.py` (pure plan + digest-bound confirmation), `redops/operator_view.py` (status classification, `EngagementState`, `verdict`), `redops plan` command, `start` confirmation (`--yes` / interactive / refuse without tty), TUI `PreflightModal`, Tasks and Status tabs, cancel binding.
- Approval decisions (`ApprovalRecord`) carry engagement, phase, actor, waiting task ids and capabilities, and are written to the audit ledger; the engine ledgers `gate_decision` per task.
- Uniform TASK_* event payloads. Fixed TUI engagement screen calling a nonexistent `refresh_now`.
- Docs: `docs/operator-view.md`. Tests: `tests/test_operator_view.py`.
- Gap: `Ledger` has no `on_event`, so the orchestrator's generic audit subscription never fired; only operator decisions are now written explicitly.
