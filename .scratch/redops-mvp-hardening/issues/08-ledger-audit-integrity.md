# 08 — Make audit-ledger integrity and failure behavior explicit

Status: open
Agent: Data & Audit Agent
Priority: P1
Type: task
Blocked by: none

## Context
`ExecutionEngine._ledger_emit()` currently catches and suppresses all ledger exceptions. That protects execution availability but can make an engagement appear fully audited when records were not persisted.

## Work
- Define audit event schema, required fields, and sensitive-field redaction.
- Add sequence numbers and integrity chaining or another tamper-evident mechanism appropriate to the existing ledger design.
- Distinguish audit unavailable/degraded from normal execution.
- Decide which operations must fail closed if audit persistence is unavailable (at minimum, privileged/approval-sensitive operations need an explicit policy).
- Surface audit health to runtime/UI and reports.
- Add verification tooling/tests for ledger integrity.

## Acceptance criteria
- Ledger records are ordered and verifiable.
- Tampering or missing sequence entries is detected by verification tests.
- Audit write failures are never silently represented as successful audit.
- Secrets and credentials are redacted in nested option structures, not just top-level keys.
- Operator sees degraded audit state and the configured execution response.

## Likely files
`redops/kernel/ledger.py`, `redops/core/execution_engine.py`, event definitions, runtime/TUI, tests.

## Dependencies
Coordinate event schema with Tickets 06 and 10.


## Comments
