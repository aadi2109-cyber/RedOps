# 06 — Connect evidence and replay records to real execution lifecycle

Status: claimed
Agent: Data & Audit Agent
Priority: P1
Type: task
Blocked by: none

## Context
The snapshot contains kernel modules for evidence, facts, ledger, replay, and workflow. The runtime path needs a clear, tested relationship between adapter execution, finding creation, evidence persistence, and replay.

## Work
- Map the current write/read paths for `EvidenceStore`, `ReplayLog`, `FactStore`, and `Ledger`.
- Define stable operation IDs and propagate them from task creation through adapter execution and finding persistence.
- Persist evidence references and provenance for every finding; include source capability, engagement, operation, timestamp, and integrity hash.
- Ensure sensitive evidence is redacted or access-controlled before persistence/reporting.
- Connect replay records to actual lifecycle events so an engagement timeline can be reconstructed.
- Remove silent suppression of audit persistence failures; define fail-closed vs degraded-mode behavior explicitly and surface it to operators.
- Avoid storing duplicate raw payloads in multiple stores without a documented reason.

## Acceptance criteria
- An E2E local-fixture run can be replayed into an ordered operation timeline.
- Each finding links to evidence and the operation that produced it.
- Evidence integrity hashes are verified in tests.
- Audit write failure is visible and follows an explicit policy.
- Sensitive tokens/credentials do not appear in evidence, replay, or ledger fixtures.

## Likely files
`redops/kernel/evidence.py`, `facts.py`, `ledger.py`, `replay.py`, `redops/core/execution_engine.py`, finding lifecycle/models, reporting, tests.

## Dependencies
Coordinate operation/result schema with Tickets 04 and 09.


## Comments

### Progress (claude)
- Engine stamps each finding (operation_id, source_capability, evidence_id, evidence_hash), redacts it, stores evidence and a replay record per operation; `timeline()` / `provenance_summary()`; failures counted, ledgered, published, shown in `audit_health()`; privileged ops refuse to start while provenance persistence is failing.
- EvidenceStore: engagement/capability/sha256 columns (added in place), redaction on write, `verify`, `verify_engagement`. FactStore now persists the finding itself (not the event wrapper) from FINDING_CREATED.
- Tests `tests/test_evidence_provenance.py`; docs `docs/evidence-provenance.md`.
- Not done: replay records only executed operations (blocked tasks are in the ledger); tool_command is `<tool> <target>` (adapters do not expose real argv); ledger `verify-ledger` does not yet cross-check evidence ids; schema migration framework is ticket 07.
