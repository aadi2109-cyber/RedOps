# 03 — Add execution supervision with real cancellation semantics

Status: claimed
Agent: Execution Agent
Priority: P0
Type: task
Blocked by: none

## Context
`redops/core/execution_engine.py` runs synchronous adapter work through `run_in_executor()` wrapped by `asyncio.wait_for()`. Timing out the await does not, by itself, stop the worker thread or the underlying operation.

## Work
- Introduce an execution supervisor/lifecycle abstraction for adapter invocations.
- Define cooperative cancellation for native Python/network adapters.
- For subprocess adapters, terminate the process tree, wait for exit, and escalate safely if required.
- Ensure network operations have bounded connect/read/total timeouts and can be cancelled.
- Track task states consistently: queued, running, cancelling, cancelled, timed_out, completed, failed.
- Prevent cleanup or engagement completion from claiming a task stopped until its worker/process has actually stopped or has been explicitly marked orphaned.
- Make cancellation idempotent and safe during shutdown.

## Acceptance criteria
- A timed-out fixture adapter demonstrably stops its work.
- A cancelled subprocess fixture is terminated and reaped.
- No background worker continues mutating engagement state after cancellation is acknowledged.
- Repeated cancellation requests are safe.
- Tests cover timeout, user cancellation, runtime shutdown, and cleanup failure.
- Resource limits and timeout behavior are documented per adapter type.

## Likely files
`redops/core/execution_engine.py`, `redops/adapters/base.py`, subprocess adapters, runtime shutdown path, tests.

## Dependencies
Coordinate task-state/result contract with Tickets 04 and 09.


## Comments
- 2026-12-01: Implemented in `redops/core/supervision.py` (`CancelToken`, `run_command`, `TaskState`) and `ExecutionEngine` (`cancel_task`, `cancel_all`, `shutdown`, `task_state`, `orphaned_task_ids`). All subprocess adapters use `ToolAdapter.run_command`; native adapters and `ScopedHttpClient` poll the token. Documented in `docs/adapter-execution.md`. Not done here: adapter `prepare()` version probes still use a plain 5 s `subprocess.run`; runtime/CLI has no user-facing cancel command yet (belongs with ticket 10). New `cancelled` status is minimal; the full result contract is ticket 04. Left open for review.
