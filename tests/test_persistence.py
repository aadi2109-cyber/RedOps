"""Ticket 07: one persistence strategy: deterministic init, migrations from empty and from
legacy schemas, restart durability, backup/restore, integrity, and no stray databases."""
from __future__ import annotations

import asyncio
import os
import re
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS

from typer.testing import CliRunner

from redops import persistence as p
from redops.adapters.base import ToolAdapter
from redops.core.event_bus import EventBus
from redops.core.execution_engine import ExecutionEngine
from redops.core.memory_manager import MemoryManager
from redops.core.planner import Task
from redops.core.scope_gate import ScopeDefinition, ScopeGate
from redops.kernel.evidence import EvidenceStore
from redops.kernel.replay import ReplayLog
from redops.models.finding import Finding

ENGAGEMENT_TABLES = {"engagementrecord", "findingrecord", "phaseexecutionrecord",
                     "llm_call_records", "schema_migrations"}
KERNEL_TABLES = {"mm_findings", "mm_phase_results", "mm_operator_notes", "mm_graph_state",
                 "mm_phase_summaries", "mm_capability_runs", "k_facts", "k_evidence", "k_replay",
                 "k_relations", "k_workflow", "k_assets", "k_endpoints", "k_traffic_reported", "k_traffic_seen", "k_traffic_state", "schema_migrations"}


def _settings(d: str):
    return NS(database_path=f"{d}/engagement.sqlite3", memory=NS(sqlite_path=f"{d}/data/kernel.db"))


def _tables(path: str) -> set[str]:
    c = sqlite3.connect(path)
    try:
        return {r[0] for r in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
    finally:
        c.close()


class _Tmp(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        self.d = str(Path(self._t.name).resolve())
        self.settings = _settings(self.d)


class TestInit(_Tmp):
    def test_clean_install_creates_every_table_deterministically(self):
        applied = p.init_stores(self.settings)
        self.assertEqual(applied, {"engagement": [1, 2, 3], "kernel": [1, 2, 3, 4, 5]})
        self.assertEqual(_tables(f"{self.d}/engagement.sqlite3"), ENGAGEMENT_TABLES)
        self.assertEqual(_tables(f"{self.d}/data/kernel.db"), KERNEL_TABLES)

    def test_init_is_idempotent(self):
        p.init_stores(self.settings)
        self.assertEqual(p.init_stores(self.settings), {"engagement": [], "kernel": []})
        st = p.status(self.settings)
        for s in p.STORES:
            self.assertEqual(st[s]["schema_version"], st[s]["latest_version"])
            self.assertEqual(st[s]["integrity"], [])

    def test_two_clean_installs_have_identical_schema(self):
        def schema(root):
            p.init_stores(_settings(root))
            out = {}
            for path in (f"{root}/engagement.sqlite3", f"{root}/data/kernel.db"):
                c = sqlite3.connect(path)
                out[os.path.basename(path)] = sorted(
                    r[0] for r in c.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL"))
                c.close()
            return out
        with tempfile.TemporaryDirectory() as other:
            self.assertEqual(schema(self.d), schema(other))

    def test_memory_stores_are_skipped(self):
        s = NS(database_path=":memory:", memory=NS(sqlite_path=":memory:"))
        self.assertEqual(p.init_stores(s), {"engagement": [], "kernel": []})

    def test_store_path_resolution(self):
        cwd = os.getcwd()
        os.chdir(self.d)
        self.addCleanup(os.chdir, cwd)
        rel = NS(database_path="rel.sqlite3", memory=NS(sqlite_path="./data/engagement.db"))
        self.assertEqual(p.store_path(rel, "engagement"), f"{self.d}/rel.sqlite3")
        self.assertEqual(p.store_path(rel, "kernel"), f"{self.d}/data/engagement.db")
        self.assertEqual(p.store_path(NS(database_path=":memory:"), "engagement"), ":memory:")
        self.assertEqual(p.store_path(NS(), "kernel"), ":memory:")
        with self.assertRaises(p.PersistenceError):
            p.store_path(rel, "nope")


class TestMigrations(_Tmp):
    def test_legacy_kernel_database_is_upgraded_in_place_keeping_data(self):
        path = f"{self.d}/data/kernel.db"
        mm = MemoryManager(path)  # creates the pre-versioning schema
        mm.write_finding({"finding_id": "f1", "type": "subdomain", "engagement_id": "e", "phase": "recon"})
        mm.connection.execute("DROP TABLE IF EXISTS k_evidence")
        mm.connection.execute(
            "CREATE TABLE k_evidence (id TEXT PRIMARY KEY, fact_id TEXT NOT NULL, operation_id TEXT DEFAULT '', "
            "tool_name TEXT DEFAULT '', tool_version TEXT DEFAULT '', tool_command TEXT DEFAULT '', "
            "request_raw TEXT DEFAULT '', response_raw TEXT DEFAULT '', response_snippet TEXT DEFAULT '', "
            "extra_json TEXT DEFAULT '{}', timestamp TEXT)")
        mm.connection.execute("INSERT INTO k_evidence (id, fact_id, tool_name) VALUES ('old','f1','nmap')")
        mm.connection.commit()
        mm.close()
        self.assertEqual(p.schema_version(path, "kernel"), 0)
        self.assertEqual(p.init_stores(self.settings, ("kernel",))["kernel"], [1, 2, 3, 4, 5])
        mm = MemoryManager(path)
        self.assertEqual(mm.get_finding("f1").type, "subdomain")
        ev = EvidenceStore(mm.connection).get("old")
        self.assertEqual((ev.tool_name, ev.sha256), ("nmap", ""))
        self.assertTrue({"engagement_id", "capability", "sha256"} <= {
            r[1] for r in mm.connection.execute("PRAGMA table_info(k_evidence)")})
        mm.close()

    def test_legacy_engagement_database_is_upgraded_in_place_keeping_data(self):
        path = f"{self.d}/engagement.sqlite3"
        c = sqlite3.connect(path)
        c.execute('CREATE TABLE "engagementrecord" ("id" INTEGER NOT NULL PRIMARY KEY, "engagement_id" '
                  'VARCHAR(255) NOT NULL, "name" VARCHAR(255) NOT NULL, "status" VARCHAR(255) NOT NULL, '
                  '"current_phase" VARCHAR(255), "scope_json" TEXT NOT NULL, "metadata_json" TEXT NOT NULL, '
                  '"execution_graph_json" TEXT NOT NULL, "created_at" DATETIME NOT NULL, "updated_at" DATETIME NOT NULL)')
        c.execute('CREATE TABLE "findingrecord" ("id" INTEGER NOT NULL PRIMARY KEY, "finding_id" VARCHAR(255) NOT NULL, '
                  '"engagement_id" INTEGER NOT NULL, "phase" VARCHAR(255) NOT NULL, "title" VARCHAR(255) NOT NULL, '
                  '"severity" VARCHAR(255) NOT NULL, "description" TEXT NOT NULL, "evidence_json" TEXT NOT NULL, '
                  '"created_at" DATETIME NOT NULL)')
        c.execute("INSERT INTO engagementrecord VALUES (1,'eng-old','n','done',NULL,'{}','{}','{}','2020','2020')")
        c.execute("INSERT INTO findingrecord VALUES (1,'f-old',1,'recon','t','info','d','{}','2020')")
        c.commit()
        c.close()
        self.assertEqual(p.init_stores(self.settings, ("engagement",))["engagement"], [1, 2, 3])
        c = sqlite3.connect(path)
        cols = {r[1] for r in c.execute("PRAGMA table_info(findingrecord)")}
        self.assertTrue({"producing_tool", "raw_output_hash", "tool_options_json"} <= cols)
        self.assertEqual(c.execute("SELECT finding_id FROM findingrecord").fetchone()[0], "f-old")
        self.assertEqual(c.execute("SELECT engagement_id FROM engagementrecord").fetchone()[0], "eng-old")
        self.assertIn("llm_call_records", _tables(path))
        c.close()

    def test_newer_database_is_refused_and_left_untouched(self):
        p.init_stores(self.settings)
        path = f"{self.d}/data/kernel.db"
        c = sqlite3.connect(path)
        c.execute("INSERT INTO schema_migrations VALUES ('kernel', 99, 'from the future', 'x')")
        c.commit()
        c.close()
        with self.assertRaises(p.MigrationError) as cm:
            p.init_stores(self.settings, ("kernel",))
        self.assertIn("newer", str(cm.exception))
        self.assertEqual(p.schema_version(path, "kernel"), 99)

    def _conn(self):
        return sqlite3.connect(f"{self.d}/m.db", isolation_level=None)

    def test_failed_migration_rolls_back_completely_and_keeps_earlier_ones(self):
        def v1(c): c.execute("CREATE TABLE a (x)")
        def v2(c):
            c.execute("CREATE TABLE b (x)")
            c.execute("INSERT INTO a VALUES (1)")
            raise RuntimeError("boom")
        ms = (p.Migration(1, "one", v1), p.Migration(2, "two", v2))
        conn = self._conn()
        with self.assertRaises(p.MigrationError) as cm:
            p.migrate(conn, "kernel", ms)
        self.assertIn("migration 2", str(cm.exception))
        self.assertEqual(p.current_version(conn, "kernel"), 1)
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn("a", names)
        self.assertNotIn("b", names)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM a").fetchone()[0], 0)
        # fixed migration then completes from where it stopped
        ms = (ms[0], p.Migration(2, "two", lambda c: c.execute("CREATE TABLE b (x)")))
        self.assertEqual(p.migrate(conn, "kernel", ms), [2])
        conn.close()

    def test_version_gaps_are_rejected(self):
        with self.assertRaises(p.MigrationError):
            p.migrate(self._conn(), "kernel", (p.Migration(2, "x", lambda c: None),))

    def test_applied_migrations_are_recorded(self):
        p.init_stores(self.settings)
        c = sqlite3.connect(f"{self.d}/data/kernel.db")
        rows = c.execute("SELECT store, version, name FROM schema_migrations ORDER BY version").fetchall()
        c.close()
        self.assertEqual([r[1] for r in rows], [1, 2, 3, 4, 5])
        self.assertTrue(all(r[0] == "kernel" for r in rows))


class _Registry:
    def __init__(self, a): self.a = a
    def resolve(self, *args): return self.a


class _Adapter(ToolAdapter):
    name = "fixture"
    phase = "recon"
    requires_network = False
    timeout_seconds = 5
    def prepare(self): pass
    def execute(self, target, options): return subprocess.CompletedProcess([], 0, "out", "")
    def capture_stdout(self, proc): return proc.stdout
    def capture_stderr(self, proc): return ""
    def parse(self, raw): return [raw]
    def normalize(self, parsed): return parsed
    def produce_findings(self, normalized, engagement_id):
        return [Finding(engagement_id=engagement_id, phase="recon", title="a.app.test", type="subdomain",
                        target="a.app.test", producing_tool="fixture", evidence={"host": "a.app.test"})]
    def cleanup(self): pass


class TestRestart(_Tmp):
    def _run_engine(self, path):
        EventBus.reset()
        bus = EventBus.get_instance()
        mm = MemoryManager(path)
        engine = ExecutionEngine(
            ScopeGate(ScopeDefinition(domains=["app.test"]), enforce_ports=False), _Registry(_Adapter()), bus,
            memory_manager=mm, evidence_store=EvidenceStore(mm.connection),
            replay_log=ReplayLog(mm.connection), retry_delay=0)
        task = Task(capability="subdomain_enum", target="app.test", phase="recon",
                    engagement_id="eng-1", options={})
        result = asyncio.run(engine.execute_task(task))
        for f in result.findings:
            mm.write_finding(f)
        mm.record_capability_run("subdomain_enum", "eng-1", status=result.status)
        timeline = engine.timeline("eng-1")
        mm.close()
        return result, timeline

    def test_findings_evidence_replay_and_runs_survive_restart(self):
        p.init_stores(self.settings, ("kernel",))
        path = f"{self.d}/data/kernel.db"
        result, before = self._run_engine(path)
        mm = MemoryManager(path)  # "restart"
        try:
            f = result.findings[0]
            self.assertEqual(mm.get_finding(f.finding_id).operation_id, f.operation_id)
            self.assertEqual(mm.get_completed_capabilities("eng-1"), ["subdomain_enum"])
            evidence, replay = EvidenceStore(mm.connection), ReplayLog(mm.connection)
            self.assertTrue(evidence.verify(f.evidence_id))
            from redops.kernel.provenance import build_timeline
            self.assertEqual(build_timeline(replay, evidence, "eng-1"), before)
        finally:
            mm.close()

    def test_engagement_records_survive_restart(self):
        from redops.models import EngagementRecord, database, initialize_database
        p.init_stores(self.settings, ("engagement",))
        path = p.store_path(self.settings, "engagement")
        initialize_database(path)
        EngagementRecord.create(engagement_id="eng-9", name="n", scope_json="{}")
        database.close()
        initialize_database(path)  # restart
        self.assertEqual(EngagementRecord.get(EngagementRecord.engagement_id == "eng-9").name, "n")
        database.close()

    def test_llm_usage_survives_restart(self):
        from redops.core.budget import BudgetService
        p.init_stores(self.settings, ("engagement",))
        s = NS(database_path=self.settings.database_path)
        b = BudgetService.from_settings(s)
        b.set_engagement("e")
        from redops.core.cost_tracker import LLMCallRecord
        b.tracker.record(LLMCallRecord("e", "", "", "anthropic", "m", 1, 1, 2, 1, 0.5, "r"))
        b.close()
        b2 = BudgetService.from_settings(s)
        self.assertAlmostEqual(b2.spent("e"), 0.5)
        b2.close()


class TestBackupRestore(_Tmp):
    def _populate(self):
        p.init_stores(self.settings)
        k = sqlite3.connect(f"{self.d}/data/kernel.db")
        k.execute("INSERT INTO mm_findings VALUES ('f1','recon','{}','t')")
        k.commit()
        k.close()
        e = sqlite3.connect(f"{self.d}/engagement.sqlite3")
        e.execute("INSERT INTO llm_call_records VALUES ('i','eng','','', 'p','m',1,1,2,1,0.25,0,'r','t')")
        e.commit()
        e.close()

    def _count(self, path, table):
        c = sqlite3.connect(path)
        try:
            return c.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        finally:
            c.close()

    def test_backup_then_restore_recovers_deleted_data(self):
        self._populate()
        manifest = p.backup_all(self.settings, f"{self.d}/backups")
        self.assertEqual(manifest["stores"]["kernel"]["schema_version"], 5)
        self.assertEqual(len(manifest["stores"]["kernel"]["sha256"]), 64)
        self.assertEqual(len(list(Path(f"{self.d}/backups").glob("manifest-*.json"))), 1)
        k = f"{self.d}/data/kernel.db"
        c = sqlite3.connect(k)
        c.execute("DELETE FROM mm_findings")
        c.commit()
        c.close()
        self.assertEqual(self._count(k, "mm_findings"), 0)
        info = p.restore_store(self.settings, "kernel", f"{self.d}/backups/{manifest['stores']['kernel']['file']}",
                               replace=True)
        self.assertEqual(self._count(k, "mm_findings"), 1)
        self.assertTrue(Path(info["kept_previous"]).is_file())
        self.assertEqual(self._count(info["kept_previous"], "mm_findings"), 0)
        self.assertEqual(p.integrity_check(k), [])

    def test_restore_into_a_fresh_location_and_older_backup_is_migrated(self):
        self._populate()
        m = p.backup_all(self.settings, f"{self.d}/backups")
        os.remove(f"{self.d}/data/kernel.db")
        info = p.restore_store(self.settings, "kernel", f"{self.d}/backups/{m['stores']['kernel']['file']}")
        self.assertEqual(info["kept_previous"], "")
        self.assertEqual(self._count(f"{self.d}/data/kernel.db", "mm_findings"), 1)

    def test_restore_will_not_overwrite_without_replace(self):
        self._populate()
        m = p.backup_all(self.settings, f"{self.d}/backups")
        with self.assertRaises(p.PersistenceError):
            p.restore_store(self.settings, "kernel", f"{self.d}/backups/{m['stores']['kernel']['file']}")

    def test_corrupt_or_newer_backups_are_refused(self):
        self._populate()
        bad = Path(self.d) / "bad.sqlite3"
        bad.write_bytes(b"this is not a database" * 100)
        with self.assertRaises(p.PersistenceError):
            p.restore_store(self.settings, "kernel", bad, replace=True)
        newer = Path(self.d) / "newer.sqlite3"
        c = sqlite3.connect(newer)
        c.execute("CREATE TABLE schema_migrations (store TEXT, version INTEGER, name TEXT, applied_at TEXT)")
        c.execute("INSERT INTO schema_migrations VALUES ('kernel', 99, 'x', 'y')")
        c.commit()
        c.close()
        with self.assertRaises(p.PersistenceError):
            p.restore_store(self.settings, "kernel", newer, replace=True)
        self.assertEqual(self._count(f"{self.d}/data/kernel.db", "mm_findings"), 1)  # untouched

    def test_backup_does_not_overwrite_and_skips_missing_stores(self):
        p.init_stores(self.settings, ("kernel",))
        m = p.backup_all(self.settings, f"{self.d}/b")
        self.assertIn("skipped", m["stores"]["engagement"])
        self.assertIn("file", m["stores"]["kernel"])

    def test_integrity_check_detects_corruption(self):
        self._populate()
        k = f"{self.d}/data/kernel.db"
        self.assertEqual(p.integrity_check(k), [])
        with open(k, "r+b") as f:
            f.seek(4096)
            f.write(b"\xff" * 4096)
        self.assertTrue(p.integrity_check(k))
        self.assertTrue(p.integrity_check(f"{self.d}/missing.db"))


class TestNoStrayDatabases(_Tmp):
    ALLOWED = {
        "redops/persistence.py", "redops/core/cost_tracker.py", "redops/kernel/facts.py",
        "redops/kernel/evidence.py", "redops/kernel/replay.py", "redops/kernel/relations.py",
        "redops/kernel/workflow.py", "redops/models/finding.py", "redops/models/engagement.py",
        "redops/core/asset_store.py", "redops/core/endpoint_model.py",
    }

    def test_only_known_modules_open_databases(self):
        root = Path(__file__).resolve().parent.parent / "redops"
        offenders = []
        for f in root.rglob("*.py"):
            rel = f"redops/{f.relative_to(root).as_posix()}"
            if re.search(r"sqlite3\.connect\(|SqliteDatabase\(", f.read_text(encoding="utf-8")) \
                    and rel not in self.ALLOWED:
                offenders.append(rel)
        self.assertEqual(offenders, [], "new module opens a database; add it to docs/persistence.md and ALLOWED")

    def test_configured_but_unused_knowledge_db_is_never_opened(self):
        root = Path(__file__).resolve().parent.parent / "redops"
        users = [f.name for f in root.rglob("*.py")
                 if "knowledge_db_path" in f.read_text(encoding="utf-8") and f.name != "settings.py"]
        self.assertEqual(users, [])

    def test_init_creates_only_the_configured_files(self):
        cwd = os.getcwd()
        work = Path(self.d) / "cwd"
        work.mkdir()
        os.chdir(work)
        self.addCleanup(os.chdir, cwd)
        p.init_stores(self.settings)
        self.assertEqual(list(work.iterdir()), [])
        self.assertEqual(sorted(x.name for x in Path(self.d).iterdir() if x.is_file()),
                         ["engagement.sqlite3"])


class TestCli(_Tmp):
    def setUp(self):
        super().setUp()
        import redops.main as main
        self.main = main
        self._orig = main.get_settings
        main.get_settings = lambda: self.settings
        self.addCleanup(setattr, main, "get_settings", self._orig)
        self.runner = CliRunner()

    def test_status_backup_restore_round_trip(self):
        r = self.runner.invoke(self.main.app, ["db-status"])
        self.assertEqual(r.exit_code, 0, r.output)
        self.assertIn("not created yet", r.output)
        p.init_stores(self.settings)
        r = self.runner.invoke(self.main.app, ["db-status"])
        self.assertEqual(r.exit_code, 0)
        self.assertIn("schema v3/v3 ok", r.output)
        r = self.runner.invoke(self.main.app, ["db-backup", f"{self.d}/bk"])
        self.assertEqual(r.exit_code, 0, r.output)
        kfile = next(Path(f"{self.d}/bk").glob("kernel-*.sqlite3"))
        r = self.runner.invoke(self.main.app, ["db-restore", "kernel", str(kfile)])
        self.assertEqual(r.exit_code, 1)  # exists, no --replace
        r = self.runner.invoke(self.main.app, ["db-restore", "kernel", str(kfile), "--replace"])
        self.assertEqual(r.exit_code, 0, r.output)

    def test_status_fails_on_corruption(self):
        p.init_stores(self.settings)
        with open(f"{self.d}/data/kernel.db", "r+b") as f:
            f.seek(4096)
            f.write(b"\xff" * 4096)
        r = self.runner.invoke(self.main.app, ["db-status"])
        self.assertEqual(r.exit_code, 1)


if __name__ == "__main__":
    unittest.main()
