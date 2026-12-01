# 07 — Define a consistent persistence strategy and schema migrations

Status: open
Agent: Data & Audit Agent
Priority: P1
Type: task
Blocked by: none

## Context
The snapshot has multiple SQLite-backed components and independently configured paths/connections. This may be intentional, but ownership, transaction boundaries, lifecycle, and backup behavior need to be explicit.

## Work
- Inventory every database path, connection creator, schema, and owner.
- Decide and document whether stores share one database or remain separate databases; do not consolidate blindly.
- Centralize configuration and connection lifecycle for each approved store.
- Add schema versioning and repeatable migrations.
- Define transaction boundaries for engagement, task, finding, evidence, cost, and audit writes.
- Add integrity check and backup/restore procedures.
- Ensure engagement data is isolated and test fixtures use synthetic records only.

## Acceptance criteria
- A clean installation initializes all required stores deterministically.
- Migrations work from an empty database and from the current supported schema.
- Restart preserves engagement/task/finding state.
- Backup/restore is tested.
- No component silently creates an unexpected database path.
- Persistence ownership and transaction boundaries are documented.

## Likely files
`redops/config/settings.py`, `redops/models/`, `redops/kernel/`, `redops/core/cost_tracker.py`, runtime initialization, tests.

## Dependencies
Coordinate evidence/cost schemas with Tickets 05 and 06.


## Comments
