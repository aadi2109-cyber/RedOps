"""
persistence.py — the one place that decides where RedOps keeps data, how schemas
evolve, and how the data is checked, backed up and restored.

Stores (separate SQLite files, on purpose — see docs/persistence.md):

``engagement``  ``settings.database_path``     engagement/finding/phase records (peewee)
                                               and LLM usage (``llm_call_records``)
``kernel``      ``settings.memory.sqlite_path`` facts, findings JSON, capability runs,
                                               evidence, replay, relations, workflow,
                                               client asset index (``k_assets``),
                                               traffic state and endpoint model
                                               (``k_traffic_*``, ``k_endpoints``)

The audit ledger is a hash-chained JSONL file (``operator_log_path``), not SQLite; it
has its own verification (``verify-ledger``).

Schema changes are numbered migrations recorded in ``schema_migrations``. ``init_stores``
applies pending ones to each store, in order, each in its own transaction, so an empty
database and a database from any earlier supported release both end up on the current
schema. A database newer than this release is refused rather than guessed at.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

logger = logging.getLogger(__name__)

ENGAGEMENT = "engagement"
KERNEL = "kernel"
STORES = (ENGAGEMENT, KERNEL)
MEMORY = ":memory:"


class PersistenceError(RuntimeError):
    pass


class MigrationError(PersistenceError):
    pass


# ── where data lives ─────────────────────────────────────────────────────────

def store_path(settings, store: str) -> str:
    """The configured path of ``store`` as an absolute path (``:memory:`` is kept).

    Every component that opens a store takes its path from here, so a relative
    setting resolves one way (against the working directory at startup) and
    ``db-status`` can show exactly what will be used.
    """
    if store == ENGAGEMENT:
        raw = getattr(settings, "database_path", None)
    elif store == KERNEL:
        raw = getattr(getattr(settings, "memory", None), "sqlite_path", None)
    else:
        raise PersistenceError(f"unknown store {store!r}")
    if not isinstance(raw, str) or not raw:
        return MEMORY
    return raw if raw == MEMORY else str(Path(raw).expanduser().resolve())


def store_paths(settings) -> dict[str, str]:
    return {s: store_path(settings, s) for s in STORES}


# ── migrations ───────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    apply: Callable[[sqlite3.Connection], None]


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {r[1] for r in conn.execute(f'PRAGMA table_info("{table}")')}


def _add_missing_columns(conn: sqlite3.Connection, table: str, columns) -> None:
    existing = _columns(conn, table)
    if not existing:
        return  # table absent: the baseline migration creates it with every column
    for name, ddl in columns:
        if name not in existing:
            conn.execute(f'ALTER TABLE "{table}" ADD COLUMN {name} {ddl}')


def _peewee_ddl(conn: sqlite3.Connection, models) -> None:
    """Create peewee models' tables and indexes (IF NOT EXISTS) on ``conn``."""
    for model in models:
        sql, params = model._schema._create_table(safe=True).query()
        conn.execute(sql, params)
        for ctx in model._schema._create_indexes(safe=True):
            isql, iparams = ctx.query()
            conn.execute(isql, iparams)


def _engagement_v1(conn: sqlite3.Connection) -> None:
    from redops.models import EngagementRecord, FindingRecord, PhaseExecutionRecord
    _peewee_ddl(conn, (EngagementRecord, FindingRecord, PhaseExecutionRecord))


def _engagement_v2(conn: sqlite3.Connection) -> None:
    from redops.models.finding import _PROVENANCE_COLUMNS
    _add_missing_columns(conn, "findingrecord", _PROVENANCE_COLUMNS)


def _engagement_v3(conn: sqlite3.Connection) -> None:
    from redops.core.cost_tracker import _CREATE_TABLE
    conn.execute(_CREATE_TABLE)
    conn.execute("CREATE INDEX IF NOT EXISTS llm_call_records_eng ON llm_call_records(engagement_id)")


def _kernel_v1(conn: sqlite3.Connection) -> None:
    from redops.kernel import evidence, relations, replay, workflow
    from redops.kernel.facts import _DDL as facts_ddl
    for ddl in (*facts_ddl, evidence._DDL, replay._DDL, relations._DDL, workflow._DDL):
        conn.execute(ddl)


def _kernel_v2(conn: sqlite3.Connection) -> None:
    from redops.kernel.evidence import _ADDED_COLUMNS
    _add_missing_columns(conn, "k_evidence", _ADDED_COLUMNS)
    conn.execute("CREATE INDEX IF NOT EXISTS k_evidence_fact ON k_evidence(fact_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS k_evidence_op ON k_evidence(operation_id)")


def _kernel_v3(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE INDEX IF NOT EXISTS k_replay_eng ON k_replay(engagement_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS k_facts_eng ON k_facts(engagement_id)")


def _kernel_v4(conn: sqlite3.Connection) -> None:
    from redops.core.asset_store import _DDL as asset_ddl
    for ddl in asset_ddl:
        conn.execute(ddl)


def _kernel_v5(conn: sqlite3.Connection) -> None:
    from redops.core.endpoint_model import _DDL as traffic_ddl
    for ddl in traffic_ddl:
        conn.execute(ddl)


MIGRATIONS: dict[str, tuple[Migration, ...]] = {
    ENGAGEMENT: (
        Migration(1, "baseline: engagement, finding, phase records", _engagement_v1),
        Migration(2, "finding provenance columns", _engagement_v2),
        Migration(3, "llm usage records", _engagement_v3),
    ),
    KERNEL: (
        Migration(1, "baseline: facts, evidence, replay, relations, workflow", _kernel_v1),
        Migration(2, "evidence provenance columns and indexes", _kernel_v2),
        Migration(3, "replay and fact engagement indexes", _kernel_v3),
        Migration(4, "client asset index", _kernel_v4),
        Migration(5, "traffic state and endpoint model", _kernel_v5),
    ),
}

_MIGRATION_TABLE = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    store TEXT NOT NULL,
    version INTEGER NOT NULL,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL,
    PRIMARY KEY (store, version)
)
"""


def latest_version(store: str) -> int:
    return MIGRATIONS[store][-1].version


def current_version(conn: sqlite3.Connection, store: str) -> int:
    has = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
    ).fetchone()
    if not has:
        return 0
    row = conn.execute("SELECT MAX(version) FROM schema_migrations WHERE store=?", (store,)).fetchone()
    return int(row[0] or 0)


def migrate(conn: sqlite3.Connection, store: str,
            migrations: tuple[Migration, ...] | None = None) -> list[int]:
    """Apply pending migrations of ``store`` to ``conn``. Returns the versions applied.

    Each migration runs in one transaction with its version row: it lands completely
    or not at all. ``conn`` must be in autocommit mode (``isolation_level=None``).
    """
    migrations = MIGRATIONS[store] if migrations is None else migrations
    versions = [m.version for m in migrations]
    if versions != sorted(set(versions)) or (versions and versions[0] != 1):
        raise MigrationError(f"{store}: migration versions must be 1..N without gaps")
    conn.execute(_MIGRATION_TABLE)
    current = current_version(conn, store)
    if current > migrations[-1].version:
        raise MigrationError(
            f"{store} database is at schema v{current} but this release only knows up to "
            f"v{migrations[-1].version}; refusing to touch a newer database "
            "(upgrade RedOps or restore a matching backup)")
    applied: list[int] = []
    for m in migrations:
        if m.version <= current:
            continue
        conn.execute("BEGIN IMMEDIATE")
        try:
            m.apply(conn)
            conn.execute(
                "INSERT INTO schema_migrations (store, version, name, applied_at) VALUES (?,?,?,?)",
                (store, m.version, m.name, datetime.now(timezone.utc).isoformat()))
            conn.execute("COMMIT")
        except Exception as exc:
            conn.execute("ROLLBACK")
            raise MigrationError(f"{store} migration {m.version} ({m.name}) failed: {exc}") from exc
        applied.append(m.version)
        logger.info("[persistence] %s: applied migration %d (%s)", store, m.version, m.name)
    return applied


def _connect(path: str) -> sqlite3.Connection:
    if path != MEMORY:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(path, isolation_level=None, timeout=30)


def init_stores(settings, stores: tuple[str, ...] = STORES) -> dict[str, list[int]]:
    """Bring each file-backed store to the current schema. Idempotent; returns the
    migrations applied per store (empty list = already current)."""
    result: dict[str, list[int]] = {}
    for store in stores:
        path = store_path(settings, store)
        if path == MEMORY:
            result[store] = []
            continue
        conn = _connect(path)
        try:
            result[store] = migrate(conn, store)
        finally:
            conn.close()
    return result


# ── integrity, backup, restore ───────────────────────────────────────────────

def integrity_check(path: str) -> list[str]:
    """Problems SQLite finds in ``path`` (empty list = healthy)."""
    if not Path(path).is_file():
        return [f"{path}: no such database"]
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        problems = [r[0] for r in conn.execute("PRAGMA integrity_check") if r[0] != "ok"]
        problems += [f"foreign key violation in {r[0]}" for r in conn.execute("PRAGMA foreign_key_check")]
        return problems
    except sqlite3.DatabaseError as exc:
        return [f"{path}: {exc}"]
    finally:
        conn.close()


def schema_version(path: str, store: str) -> int:
    if not Path(path).is_file():
        return 0
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return current_version(conn, store)
    finally:
        conn.close()


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _copy_database(src: str, dest: Path) -> None:
    """Consistent online copy via SQLite's backup API (safe while the source is in use)."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        raise PersistenceError(f"refusing to overwrite existing file {dest}")
    source = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
    target = sqlite3.connect(str(dest))
    try:
        source.backup(target)
    finally:
        target.close()
        source.close()


def backup_all(settings, dest_dir: str | Path) -> dict:
    """Back up every file-backed store into ``dest_dir`` and write ``manifest.json``.

    Each copy is integrity-checked; a bad copy is deleted and the whole backup fails.
    """
    dest = Path(dest_dir)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    manifest = {"created_at": datetime.now(timezone.utc).isoformat(), "stores": {}}
    for store in STORES:
        src = store_path(settings, store)
        if src == MEMORY or not Path(src).is_file():
            manifest["stores"][store] = {"skipped": "no database file"}
            continue
        target = dest / f"{store}-{stamp}.sqlite3"
        _copy_database(src, target)
        problems = integrity_check(str(target))
        if problems:
            target.unlink()
            raise PersistenceError(f"backup of {store} failed its integrity check: {problems[:3]}")
        manifest["stores"][store] = {
            "file": target.name, "source": src, "sha256": _sha256(target),
            "schema_version": schema_version(str(target), store),
        }
    (dest / f"manifest-{stamp}.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def restore_store(settings, store: str, backup: str | Path, *, replace: bool = False) -> dict:
    """Restore ``store`` from a backup file made by ``backup_all``.

    The backup is verified first (readable, integrity ok, schema not newer than this
    release). An existing database is only replaced with ``replace=True``, and is kept
    beside the target as ``<name>.pre-restore-<stamp>``. Stop RedOps before restoring.
    """
    if store not in STORES:
        raise PersistenceError(f"unknown store {store!r}")
    backup = Path(backup)
    target = Path(store_path(settings, store))
    if str(target) == MEMORY:
        raise PersistenceError(f"{store} is configured in-memory; nothing to restore to")
    problems = integrity_check(str(backup))
    if problems:
        raise PersistenceError(f"backup failed its integrity check: {problems[:3]}")
    version = schema_version(str(backup), store)
    if version > latest_version(store):
        raise PersistenceError(
            f"backup is schema v{version}, newer than this release (v{latest_version(store)})")
    kept = None
    if target.exists():
        if not replace:
            raise PersistenceError(f"{target} exists; pass replace=True to replace it (it will be kept aside)")
        kept = target.with_name(f"{target.name}.pre-restore-{datetime.now(timezone.utc):%Y%m%dT%H%M%S%fZ}")
        shutil.move(str(target), str(kept))
        for suffix in ("-wal", "-shm"):  # stale journals must not replay onto the restored file
            side = Path(str(target) + suffix)
            if side.exists():
                side.unlink()
    staging = target.with_name(target.name + ".restoring")
    if staging.exists():
        staging.unlink()
    try:
        _copy_database(str(backup), staging)
        os.replace(staging, target)
    finally:
        if staging.exists():
            staging.unlink()
    applied = init_stores(settings, (store,))[store]  # bring an older backup up to date
    return {"store": store, "restored_to": str(target), "kept_previous": str(kept) if kept else "",
            "migrations_applied": applied, "schema_version": schema_version(str(target), store)}


def status(settings) -> dict:
    out: dict = {}
    for store in STORES:
        path = store_path(settings, store)
        exists = path != MEMORY and Path(path).is_file()
        out[store] = {
            "path": path, "exists": exists,
            "schema_version": schema_version(path, store) if exists else 0,
            "latest_version": latest_version(store),
            "integrity": integrity_check(path) if exists else [],
        }
    return out
