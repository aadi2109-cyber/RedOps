"""Ticket 06: findings link to evidence and the operation that produced them; replay
reconstructs a timeline; integrity hashes are verified; secrets never persist; and
persistence failures are visible and follow an explicit policy.
"""
from __future__ import annotations

import asyncio
import json
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from redops.adapters.base import ToolAdapter
from redops.core.event_bus import EventBus
from redops.core.events import AUDIT_DEGRADED, FINDING_CREATED
from redops.core.execution_engine import ExecutionEngine
from redops.core.memory_manager import MemoryManager
from redops.core.planner import Task
from redops.core.scope_gate import ScopeDefinition, ScopeGate
from redops.kernel.evidence import Evidence, EvidenceStore, compute_hash
from redops.kernel.ledger import Ledger
from redops.kernel.replay import OperationRecord, ReplayLog
from redops.models.finding import Finding
from redops.reporting.report import JsonReporter, ReportBuilder

BEARER = "Bearer abcdef0123456789secret"
PASSWORD = "hunter2-very-secret"
TOKEN = "tok_live_9f8e7d6c5b4a"
RAW = f"found app.test\nAuthorization: {BEARER}\nurl=http://admin:{PASSWORD}@app.test/x?token={TOKEN}\n"


class _Registry:
    def __init__(self, adapter):
        self.adapter = adapter

    def resolve(self, capability, target_type, opsec):
        return self.adapter


class _Adapter(ToolAdapter):
    name = "fixture"
    phase = "recon"
    requires_network = False
    timeout_seconds = 5

    def __init__(self):
        self.n = 0

    def prepare(self): pass

    def execute(self, target, options):
        return subprocess.CompletedProcess([], 0, RAW, "")

    def capture_stdout(self, proc): return proc.stdout
    def capture_stderr(self, proc): return ""
    def parse(self, raw): return [raw]
    def normalize(self, parsed): return parsed

    def produce_findings(self, normalized, engagement_id):
        self.n += 1
        return [Finding(
            engagement_id=engagement_id, phase="recon", title=f"sub{self.n}.app.test",
            type="subdomain", target=f"sub{self.n}.app.test", producing_tool="fixture",
            evidence={"host": f"sub{self.n}.app.test", "authorization": BEARER,
                      "seen_at": f"http://admin:{PASSWORD}@app.test/?token={TOKEN}"},
        )]

    def cleanup(self): pass


class _Base(unittest.TestCase):
    def setUp(self):
        EventBus.reset()
        self.bus = EventBus.get_instance()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ledger_path = Path(self.tmp.name) / "ledger.jsonl"
        self.ledger = Ledger(self.ledger_path)
        self.memory = MemoryManager(":memory:")
        self.bus.subscribe(FINDING_CREATED, self.memory.on_event)
        self.evidence = EvidenceStore(self.memory.connection)
        self.replay = ReplayLog(self.memory.connection)
        self.adapter = _Adapter()
        self.engine = self._engine()

    def _engine(self, **kw):
        return ExecutionEngine(
            ScopeGate(ScopeDefinition(domains=["app.test"]), enforce_ports=False),
            _Registry(self.adapter), self.bus, ledger=self.ledger, memory_manager=self.memory,
            evidence_store=self.evidence, replay_log=self.replay, retry_delay=0, **kw)

    def run_task(self, target="app.test", **opts):
        opts.setdefault("api_key", "sk-should-not-persist-123456")
        task = Task(capability="subdomain_enum", target=target, phase="recon",
                    engagement_id="eng-1", options=opts)
        return asyncio.run(self.engine.execute_task(task))

    def dump_all_tables(self) -> str:
        conn = self.memory.connection
        out = []
        for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'"):
            out.extend(str(r) for r in conn.execute(f"SELECT * FROM {name}"))
        return "\n".join(out)


class TestLifecycleLinks(_Base):
    def test_each_finding_links_to_its_operation_and_evidence(self):
        result = self.run_task()
        f = result.findings[0]
        self.assertEqual(result.result.operation_id, f.operation_id)
        self.assertEqual(f.source_capability, "subdomain_enum")
        chain = self.evidence.get_chain(f.finding_id)
        self.assertEqual(len(chain), 1)
        self.assertEqual(chain[0].id, f.evidence_id)
        self.assertEqual(chain[0].sha256, f.evidence_hash)
        self.assertEqual(chain[0].operation_id, f.operation_id)
        self.assertEqual((chain[0].engagement_id, chain[0].capability), ("eng-1", "subdomain_enum"))
        self.assertTrue(self.evidence.verify(f.evidence_id))

    def test_stamped_finding_is_what_the_fact_store_persists(self):
        f = self.run_task().findings[0]
        stored = self.memory.get_finding(f.finding_id)
        self.assertEqual(stored.operation_id, f.operation_id)
        self.assertEqual(stored.evidence_hash, f.evidence_hash)

    def test_replay_reconstructs_an_ordered_timeline(self):
        r1, r2, r3 = (self.run_task(target="app.test", n=i) for i in range(3))
        timeline = self.engine.timeline("eng-1")
        self.assertEqual([t["operation_id"] for t in timeline],
                         [r.result.operation_id for r in (r1, r2, r3)])
        self.assertEqual([t["sequence"] for t in timeline], [0, 1, 2])
        for t, r in zip(timeline, (r1, r2, r3)):
            self.assertEqual((t["capability"], t["tool"], t["status"]),
                             ("subdomain_enum", "fixture", r.status))
            self.assertEqual([x["finding_id"] for x in t["findings"]],
                             [r.findings[0].finding_id])
            self.assertTrue(all(e["verified"] for x in t["findings"] for e in x["evidence"]))
            self.assertEqual(len(t["raw_output"]), 1)
        self.assertEqual(self.engine.timeline("other-engagement"), [])

    def test_operation_id_matches_the_ledger(self):
        op = self.run_task().result.operation_id
        ops = [json.loads(line) for line in self.ledger_path.read_text().splitlines()]
        linked = [r for r in ops if r.get("event") == "evidence_linked" and r["operation_id"] == op]
        self.assertEqual(len(linked), 1)
        self.assertEqual(len(linked[0]["evidence_ids"]), 2)  # raw output + one finding


class TestIntegrity(_Base):
    def test_tampering_is_detected(self):
        f = self.run_task().findings[0]
        self.assertEqual(self.engine.provenance_summary("eng-1")["integrity_failures"], [])
        self.memory.connection.execute(
            "UPDATE k_evidence SET response_snippet='{\"host\": \"forged\"}' WHERE id=?",
            (f.evidence_id,))
        self.memory.connection.commit()
        self.assertFalse(self.evidence.verify(f.evidence_id))
        self.assertIn(f.evidence_id, self.engine.provenance_summary("eng-1")["integrity_failures"])
        ev = self.engine.timeline("eng-1")[0]["findings"][0]["evidence"][0]
        self.assertFalse(ev["verified"])

    def test_hash_covers_every_field(self):
        store = EvidenceStore(sqlite3.connect(":memory:"))
        ev = Evidence(fact_id="f", tool_name="t", response_snippet="s")
        store.attach(ev)
        self.assertEqual(ev.sha256, compute_hash(ev))
        for field_, value in (("tool_command", "x"), ("operation_id", "y"), ("capability", "z"),
                              ("response_raw", "r"), ("engagement_id", "e")):
            changed = Evidence(**{**ev.__dict__, field_: value})
            self.assertNotEqual(compute_hash(changed), ev.sha256, field_)
        self.assertFalse(store.verify("missing"))

    def test_old_schema_is_upgraded_in_place(self):
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE k_evidence (id TEXT PRIMARY KEY, fact_id TEXT NOT NULL, "
                     "operation_id TEXT DEFAULT '', tool_name TEXT DEFAULT '', tool_version TEXT DEFAULT '', "
                     "tool_command TEXT DEFAULT '', request_raw TEXT DEFAULT '', response_raw TEXT DEFAULT '', "
                     "response_snippet TEXT DEFAULT '', extra_json TEXT DEFAULT '{}', timestamp TEXT)")
        conn.execute("INSERT INTO k_evidence (id, fact_id, tool_name, timestamp) VALUES ('old','f','t','2020')")
        store = EvidenceStore(conn)
        old = store.get("old")
        self.assertEqual((old.engagement_id, old.sha256), ("", ""))
        self.assertFalse(store.verify("old"))  # legacy rows have no hash: not claimed verified
        store.attach(Evidence(fact_id="g", tool_name="t"))


class TestRedaction(_Base):
    def test_no_secret_reaches_any_store_ledger_or_report(self):
        result = self.run_task()
        everything = self.dump_all_tables() + self.ledger_path.read_text()
        report = ReportBuilder().build(
            type("E", (), {"engagement_id": "eng-1", "target": "app.test", "target_type": "domain",
                           "runbook_id": "x", "opsec_level": "NORMAL", "goal_description": ""})(),
            result.findings, {})
        out = Path(self.tmp.name) / "report.json"
        JsonReporter().write(report, out)
        everything += out.read_text()
        for secret in (BEARER, "abcdef0123456789secret", PASSWORD, TOKEN, "sk-should-not-persist-123456"):
            self.assertNotIn(secret, everything, secret)
        self.assertIn("[redacted]", everything)

    def test_returned_finding_is_the_redacted_one(self):
        f = self.run_task().findings[0]
        self.assertNotIn(BEARER, json.dumps(f.evidence))
        self.assertNotIn(TOKEN, json.dumps(f.evidence))

    def test_replay_log_redacts_options_itself(self):
        replay = ReplayLog(sqlite3.connect(":memory:"))
        replay.record(OperationRecord("e", "c", "t", "x", {"password": "p4ss", "n": 1}))
        self.assertNotIn("p4ss", json.dumps(replay.get_sequence("e")[0].options))


class TestSingleRawPayload(_Base):
    def test_raw_output_stored_once_findings_point_to_it(self):
        self.run_task(), self.run_task(n=2)
        rows = self.memory.connection.execute(
            "SELECT fact_id, response_raw, extra_json FROM k_evidence").fetchall()
        with_raw = [r for r in rows if r[1]]
        self.assertEqual(len(with_raw), 2)  # one per operation
        self.assertTrue(all(r[0].startswith("op:") for r in with_raw))
        finding_rows = [r for r in rows if not r[0].startswith("op:")]
        self.assertTrue(all(not r[1] and json.loads(r[2])["raw_ref"] for r in finding_rows))

    def test_oversized_output_is_capped_and_marked(self):
        big = "x" * (ExecutionEngine._RAW_CAP + 10)
        with mock.patch.object(_Adapter, "execute", lambda s, t, o: subprocess.CompletedProcess([], 0, big, "")):
            op = self.run_task().result.operation_id
        ev = self.evidence.get_by_operation(op)[0]
        self.assertEqual(len(ev.response_raw), ExecutionEngine._RAW_CAP)
        self.assertTrue(ev.extra["truncated"])


class TestPersistenceFailurePolicy(_Base):
    def test_failure_is_visible_in_events_ledger_and_health(self):
        events = []
        self.bus.subscribe(AUDIT_DEGRADED, events.append)
        with mock.patch.object(self.evidence, "attach", side_effect=sqlite3.OperationalError("disk full")):
            result = self.run_task()
        self.assertEqual(result.status, "success")  # the operation already ran: degraded, not erased
        health = self.engine.audit_health()
        self.assertEqual(health["state"], "degraded")
        self.assertEqual(health["provenance_failures"], 2)  # raw output + finding
        self.assertIn("disk full", health["last_error"])
        self.assertTrue(any(e.payload.get("component") == "evidence" for e in events))
        self.assertIn("provenance_persist_failed", self.ledger_path.read_text())
        self.assertEqual(result.findings[0].evidence_id, "")  # not claimed to be stored

    def test_replay_failure_is_also_visible(self):
        with mock.patch.object(self.replay, "record", side_effect=sqlite3.OperationalError("locked")):
            self.run_task()
        self.assertEqual(self.engine.audit_health()["provenance_failures"], 1)
        self.assertEqual(self.engine.provenance_summary("eng-1")["persist_failures"], 1)

    def test_privileged_work_refuses_to_start_while_provenance_is_failing(self):
        self.engine = self._engine(audit_fail_closed_phases={"recon"})
        with mock.patch.object(self.replay, "record", side_effect=sqlite3.OperationalError("locked")):
            self.assertEqual(self.run_task().status, "success")  # first failure is degraded mode
        blocked = self.run_task()
        self.assertEqual(blocked.status, "audit_blocked")
        self.assertIn("provenance", blocked.error)
        self.assertEqual(self.adapter.n, 1, "adapter must not run again")

    def test_healthy_engine_reports_zero_failures(self):
        self.run_task()
        h = self.engine.audit_health()
        self.assertEqual((h["state"], h["provenance_failures"]), ("ok", 0))

    def test_engine_without_stores_behaves_as_before(self):
        engine = ExecutionEngine(ScopeGate(ScopeDefinition(domains=["app.test"]), enforce_ports=False),
                                 _Registry(_Adapter()), self.bus, retry_delay=0)
        task = Task(capability="subdomain_enum", target="app.test", phase="recon",
                    engagement_id="eng-1", options={})
        self.assertEqual(asyncio.run(engine.execute_task(task)).status, "success")
        self.assertEqual(engine.timeline("eng-1"), [])


if __name__ == "__main__":
    unittest.main()
