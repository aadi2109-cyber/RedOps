# 04 — Standardize adapter outcomes and preserve partial failures

Status: open
Agent: Adapter Quality Agent
Priority: P1
Type: task
Blocked by: none

## Context
`ExecutionEngine.TaskResult` currently has a compact status set. Several adapters catch broad exceptions or continue after request failures, making it difficult to distinguish a clean zero-finding result from incomplete or failed coverage.

## Work
- Define a typed, documented adapter result contract.
- Represent at least: success (including zero findings), partial, failed, timed_out, cancelled.
- Include attempted/completed/failed request or operation counts where meaningful, findings, evidence references, warnings, and structured errors.
- Update adapter base classes and adapters incrementally to return the contract.
- Remove broad exception swallowing; convert expected failures into structured errors and allow unexpected programming errors to surface to the execution boundary.
- Ensure retry policy uses structured error classification and never retries authorization/policy failures.

## Acceptance criteria
- A successful scan with zero findings is distinct from a failed scan.
- Partial coverage is visible in CLI/TUI and report data.
- Adapter exceptions cannot silently become successful empty results.
- Retry decisions are deterministic and tested.
- Existing adapters are migrated or explicitly marked as legacy with a tracked follow-up.

## Likely files
`redops/adapters/base.py`, `redops/core/execution_engine.py`, scanning adapters, `redops/models/phase_result.py`, reporting, tests.

## Dependencies
Coordinate schema with Tickets 03, 09, and 10.


## Comments
