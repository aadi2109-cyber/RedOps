# 04 — Standardize adapter outcomes and preserve partial failures

Status: claimed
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
- 2026-12-01: Implemented in `redops/adapters/results.py` (`AdapterOutcome`, `OperationReport`, `AdapterResult`, `ErrorKind`, one retry table) and wired through `ToolAdapter.run_command` / `http_request` and `ExecutionEngine` (`TaskResult.result`, new `partial` status, `coverage()`). Broad `except Exception` removed from the HTTP adapters, `nvd_cve`, `ffuf`, `nmap`, `nuclei`; unexpected exceptions surface as `failed`/`internal`. Coverage appears in reports, CLI and TUI. Decision to review: `partial` satisfies capability prerequisites (findings are usable) but does not mark a phase completed. Docs: `docs/adapter-results.md`. The TUI only shows a run-level notification; per-task state views are ticket 10. Left open for review.
