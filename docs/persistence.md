# Persistence

`redops/persistence.py` owns store locations, schema migrations, integrity checks,
backup and restore.

## Inventory

| Store | Path setting | Opened by | Contents | Owner |
|---|---|---|---|---|
| `engagement` | `database_path` (`redops.sqlite3`) | peewee (`models/engagement.py`), `CostTracker` (via `BudgetService`) | `engagementrecord`, `findingrecord`, `phaseexecutionrecord`, `llm_call_records` | runtime / budget |
| `kernel` | `memory.sqlite_path` (`./data/engagement.db`) | `FactStore` (shared connection also used by `EvidenceStore`, `ReplayLog`); `AssetStore` opens its own connection for `k_assets`; `TrafficStateStore` for the traffic tables | `mm_*`, `k_facts`, `k_evidence`, `k_replay`, `k_relations`, `k_workflow`, `k_assets`, `k_endpoints`, `k_traffic_state`, `k_traffic_seen`, `k_traffic_reported` | engine / agent loop / `asset_analyzer` / `traffic_analyzer` |
| asset files | `REDOPS_ASSET_DIR` (`./data/assets`) | `AssetStore` | masked, content-addressed JS/CSS/HTML per engagement (see docs/traffic-analyzer.md) | `asset_analyzer` |
| audit ledger | `operator_log_path` | `Ledger` (JSONL, hash chain) | tamper-evident operation log | engine (`verify-ledger`) |

`memory.knowledge_db_path` is declared in settings but nothing opens it; a test enforces that.
`RelationStore` and `WorkflowStore` have tables in the kernel schema but are not yet wired
into the runtime.

## Decision: two SQLite files, not one

Kept separate on purpose. `engagement` is relational (peewee, foreign keys) and small and
long-lived; `kernel` is the high-write fact/evidence/replay store that is cheap to rebuild
from a run and is backed up/restored independently. Cost records sit in `engagement`
because spend must survive a kernel reset and is per-engagement accounting. The ledger is a
file with its own integrity chain and is never merged into a database. Relative paths resolve
against the working directory at startup (`store_path`), and every component takes its path
from there.

## Migrations

Numbered per store in `persistence.MIGRATIONS`, recorded in `schema_migrations`. Each runs in
its own transaction with its version row. `init_stores` runs at CLI/TUI/runtime start, before
anything opens a store, so a clean install and a database from any earlier release both reach
the current schema; a database newer than the release is refused and left untouched.
Component constructors still `CREATE TABLE IF NOT EXISTS` so in-memory test stores work; the
migrations are authoritative for files. To change a schema: add a `Migration` with the next
version, never edit an old one.

## Transaction boundaries

Writes commit per call; there is no cross-store transaction. Order is what keeps them
consistent:

1. Ledger `operation_started` (privileged work does not start without it).
2. Adapter runs. Evidence rows (redacted, hashed) are written, then the finding is stamped.
3. `FINDING_CREATED` persists the finding (kernel store), then the replay record, then ledger
   `tool_operation` / `evidence_linked`.
4. Cost row is written after each LLM call, in the engagement store.

A crash between steps leaves at worst an operation in the ledger without a replay row, or
evidence without its finding; the ledger is the authority and the timeline shows gaps rather
than inventing records. Task lifecycle state (`TaskState`) is in memory; what is durable is
the operation (replay), its capability-run record and its findings.

## Operations

* `redops db-status`: path, schema version and integrity of each store (exit 1 on a problem).
* `redops db-backup <dir>`: consistent online copy (SQLite backup API) of each store,
  integrity-checked, with `manifest-*.json` (sha256, schema version).
* `redops db-restore <store> <file> [--replace]`: verifies the backup (integrity, schema not
  newer than this release), keeps any existing database as `<name>.pre-restore-<stamp>`, then
  migrates the restored file forward. Stop RedOps first. The ledger is backed up by copying
  the JSONL file and its `.head` sidecar together.

Tests use synthetic records only (temp directories or `:memory:`).
