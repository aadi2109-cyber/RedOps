"""Ticket 08: the audit ledger is ordered, verifiable, redacted, and its failures are visible."""
from __future__ import annotations

import asyncio
import json
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest import mock

from typer.testing import CliRunner

from redops.core.event_bus import EventBus
from redops.core.events import AUDIT_DEGRADED, AUDIT_RECOVERED
from redops.core.execution_engine import ExecutionEngine
from redops.core.memory_manager import MemoryManager
from redops.core.planner import Task
from redops.core.policy import GateKeeper
from redops.core.scope_gate import ScopeDefinition, ScopeGate
from redops.kernel.ledger import AuditUnavailable, Ledger, verify_ledger
from redops.kernel.redaction import REDACTED, redact, redact_string
from redops.reporting.report import JsonReporter, MarkdownReporter, ReportBuilder


def _lines(path: Path) -> list[str]:
    return path.read_text().splitlines()


def _kinds(report) -> set[str]:
    return {e["kind"] for e in report.errors}


class _Tmp(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.path = self.dir / "ledger.jsonl"

    def tearDown(self):
        self._tmp.cleanup()

    def filled(self, n=5) -> Ledger:
        ledger = Ledger(self.path)
        for i in range(n):
            ledger.emit("step", operation_id=f"op{i}", index=i)
        return ledger


class TestChain(_Tmp):
    def test_records_are_ordered_chained_and_verifiable(self):
        self.filled(5)
        recs = [json.loads(line) for line in _lines(self.path)]
        self.assertEqual([r["seq"] for r in recs], [1, 2, 3, 4, 5])
        self.assertEqual(recs[0]["prev_hash"], "0" * 64)
        for prev, cur in zip(recs, recs[1:]):
            self.assertEqual(cur["prev_hash"], prev["hash"])
        report = verify_ledger(self.path)
        self.assertTrue(report.ok, report.errors)
        self.assertEqual((report.records, report.head_checked), (5, True))

    def test_chain_continues_across_ledger_instances(self):
        self.filled(2)
        Ledger(self.path).emit("later")
        self.assertTrue(verify_ledger(self.path).ok)
        self.assertEqual(json.loads(_lines(self.path)[-1])["seq"], 3)

    def test_empty_or_missing_ledger_verifies(self):
        self.assertTrue(verify_ledger(self.path).ok)
        self.path.write_text("")
        self.assertTrue(verify_ledger(self.path).ok)

    def test_concurrent_writers_never_fork_the_chain(self):
        ledgers = [Ledger(self.path) for _ in range(3)]  # separate instances, one file

        def work(ledger, tag):
            for i in range(40):
                ledger.emit("w", tag=tag, i=i)

        threads = [threading.Thread(target=work, args=(l, t)) for t, l in enumerate(ledgers)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        report = verify_ledger(self.path)
        self.assertTrue(report.ok, report.errors[:3])
        self.assertEqual(report.records, 120)


class TestTamperDetection(_Tmp):
    def rewrite(self, fn):
        lines = _lines(self.path)
        fn(lines)
        self.path.write_text("\n".join(lines) + "\n")

    def test_edited_record(self):
        self.filled()
        self.rewrite(lambda ls: ls.__setitem__(2, ls[2].replace('"index":2', '"index":99')))
        self.assertIn("hash_mismatch", _kinds(verify_ledger(self.path)))

    def test_deleted_record(self):
        self.filled()
        self.rewrite(lambda ls: ls.pop(2))
        kinds = _kinds(verify_ledger(self.path))
        self.assertTrue({"sequence_gap", "chain_broken"} <= kinds, kinds)

    def test_duplicated_record(self):
        self.filled()
        self.rewrite(lambda ls: ls.insert(3, ls[2]))
        self.assertIn("sequence_repeat", _kinds(verify_ledger(self.path)))

    def test_reordered_records(self):
        self.filled()
        self.rewrite(lambda ls: ls.__setitem__(slice(1, 3), [ls[2], ls[1]]))
        report = verify_ledger(self.path)
        self.assertFalse(report.ok)

    def test_injected_unchained_record(self):
        self.filled()
        self.rewrite(lambda ls: ls.insert(2, json.dumps({"event": "forged", "operation_id": ""})))
        self.assertIn("unchained_record", _kinds(verify_ledger(self.path)))

    def test_truncated_tail_is_detected_via_head_file(self):
        self.filled()
        self.rewrite(lambda ls: ls.__delitem__(slice(3, None)))
        self.assertIn("truncated", _kinds(verify_ledger(self.path)))

    def test_deleted_ledger_is_detected(self):
        self.filled()
        self.path.unlink()
        self.assertIn("ledger_missing", _kinds(verify_ledger(self.path)))

    def test_garbage_line(self):
        self.filled()
        self.rewrite(lambda ls: ls.insert(2, "{not json"))
        self.assertIn("unparseable", _kinds(verify_ledger(self.path)))

    def test_head_mismatch(self):
        self.filled()
        head = self.path.with_name(self.path.name + ".head")
        head.write_text(json.dumps({"seq": 5, "hash": "f" * 64}))
        self.assertIn("head_mismatch", _kinds(verify_ledger(self.path)))

    def test_interrupted_write_is_isolated_not_glued_to_the_next_record(self):
        self.filled(2)
        with self.path.open("ab") as fh:
            fh.write(b'{"seq": 3, "event": "half')  # crash mid-line
        ledger = Ledger(self.path)
        ledger.emit("after")
        self.assertTrue(json.loads(_lines(self.path)[-1])["event"] == "after")
        report = verify_ledger(self.path)
        self.assertFalse(report.ok)
        self.assertIn("unparseable", _kinds(report))  # visible, not silently merged


class TestLegacyFiles(_Tmp):
    def test_pre_chain_lines_are_accepted_and_pinned(self):
        legacy = [json.dumps({"event": "old", "timestamp": "t", "operation_id": "", "n": i}) for i in range(3)]
        self.path.write_text("\n".join(legacy) + "\n")
        Ledger(self.path).emit("new")
        report = verify_ledger(self.path)
        self.assertTrue(report.ok, report.errors)
        self.assertEqual((report.legacy_lines, report.records), (3, 2))  # chain-start marker + new
        self.path.write_text(self.path.read_text().replace('"n": 1', '"n": 7', 1))
        self.assertIn("legacy_changed", _kinds(verify_ledger(self.path)))


class TestRedaction(unittest.TestCase):
    def test_nested_structures(self):
        original = {
            "depth": 2,
            "headers": {"Authorization": "Bearer abcdef123456", "Accept": "text/html"},
            "auth": {"password": "hunter2", "user": "bob"},
            "targets": [{"url": "http://alice:pw@h.test/p?api_key=K1&x=1", "api_key": "K2"}],
            "cookie": "sid=abc",
            "note": "Authorization: Basic dXNlcjpwYXNz",
        }
        snapshot = json.dumps(original, sort_keys=True)
        out = redact(original)
        text = json.dumps(out)
        for secret in ("abcdef123456", "hunter2", "alice", "pw@", "K1", "K2", "sid=abc", "dXNlcjpwYXNz"):
            self.assertNotIn(secret, text, secret)
        self.assertEqual(out["depth"], 2)
        self.assertEqual(out["headers"]["Accept"], "text/html")
        self.assertEqual(out["auth"]["user"], "bob")
        self.assertIn("x=1", out["targets"][0]["url"])
        self.assertEqual(json.dumps(original, sort_keys=True), snapshot, "input is not mutated")

    def test_strings(self):
        self.assertEqual(redact_string("see http://u:p@h/x"), f"see http://{REDACTED}@h/x")
        self.assertIn(f"token={REDACTED}", redact_string("GET /a?id=1&token=abc123"))
        self.assertEqual(redact_string("plain text"), "plain text")

    def test_cyclic_structure_is_safe(self):
        d: dict = {}
        d["self"] = d
        self.assertIsNotNone(redact(d))

    def test_ledger_redacts_before_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "l.jsonl"
            Ledger(path).emit("x", options={"proxy": {"password": "p@ss"}, "items": [{"token": "t0k"}]})
            text = path.read_text()
        self.assertNotIn("p@ss", text)
        self.assertNotIn("t0k", text)
        self.assertIn(REDACTED, text)


class TestWriteFailures(_Tmp):
    def test_failure_is_raised_buffered_and_flushed_in_order_on_recovery(self):
        ledger = Ledger(self.path)
        changes = []
        ledger.set_health_listener(lambda h: changes.append(h.state))
        ledger.emit("first")
        with mock.patch.object(ledger, "_write_pending", side_effect=OSError("disk full")):
            with self.assertRaises(AuditUnavailable):
                ledger.emit("second")
            with self.assertRaises(AuditUnavailable):
                ledger.emit("third")
            health = ledger.health()
            self.assertEqual((health.state, health.buffered, health.failed_writes), ("degraded", 2, 2))
            self.assertIn("disk full", health.last_error)
        self.assertEqual(changes, ["degraded"], "listener fires on the transition, not every failure")
        ledger.emit("fourth")  # disk is back: buffered records are written first
        events = [json.loads(l)["event"] for l in _lines(self.path)]
        self.assertEqual(events, ["first", "second", "third", "fourth"])
        self.assertEqual(changes, ["degraded", "ok"])
        self.assertEqual(ledger.health().state, "ok")
        self.assertTrue(verify_ledger(self.path).ok)

    def test_unwritable_path_is_degraded_not_a_crash(self):
        ledger = Ledger(self.dir / "sub" / "l.jsonl")
        (self.dir / "sub").rmdir()
        (self.dir / "sub").write_text("a file where the directory should be")
        with self.assertRaises(AuditUnavailable):
            ledger.emit("x")
        self.assertEqual(ledger.health().state, "degraded")

    def test_buffer_overflow_drops_loudly_and_writes_a_gap_marker(self):
        ledger = Ledger(self.path, max_buffered=2)
        with mock.patch.object(ledger, "_write_pending", side_effect=OSError("down")):
            for name in ("a", "b"):
                with self.assertRaises(AuditUnavailable):
                    ledger.emit(name)
            with self.assertRaises(AuditUnavailable):
                ledger.emit("c")  # dropped
            self.assertEqual(ledger.health().dropped, 1)
        ledger.flush()
        recs = [json.loads(l) for l in _lines(self.path)]
        self.assertEqual([r["event"] for r in recs], ["a", "b", "audit_gap"])
        self.assertEqual(recs[-1]["dropped_records"], 1)

    def test_a_failed_write_is_never_reported_as_success(self):
        ledger = Ledger(self.path)
        with mock.patch.object(ledger, "_write_pending", side_effect=OSError("nope")):
            with self.assertRaises(AuditUnavailable):
                ledger.emit("x")
        self.assertFalse(self.path.exists() and self.path.read_text())


class _Runbook:
    opsec_level = "NORMAL"
    gates: list = []


class _Adapter:
    name = "fake"
    timeout_seconds = 5

    def __init__(self):
        self.executed = 0

    def prepare(self): pass

    def execute(self, target, options):
        self.executed += 1
        return subprocess.CompletedProcess([], 0, "", "")

    def capture_stdout(self, proc): return ""
    def capture_stderr(self, proc): return ""
    def parse(self, raw): return []
    def normalize(self, parsed): return []
    def produce_findings(self, normed, engagement_id): return []
    def cleanup(self): pass
    def reset_report(self):
        from redops.adapters.results import OperationReport
        self.report = OperationReport()
        return self.report


class _Registry:
    def __init__(self, adapter): self.adapter = adapter
    def resolve(self, *a, **k): return self.adapter


class TestEngineAuditPolicy(_Tmp):
    def setUp(self):
        super().setUp()
        EventBus.reset()
        self.bus = EventBus.get_instance()
        self.events = []
        self.bus.subscribe(AUDIT_DEGRADED, self.events.append)
        self.bus.subscribe(AUDIT_RECOVERED, self.events.append)
        self.ledger = Ledger(self.path)
        self.adapter = _Adapter()
        mem = MemoryManager(":memory:")
        mem.record_capability_run("web_param_discovery", "eng-1", status="success")
        self.gatekeeper = GateKeeper(self.bus)
        self.gatekeeper.approve("eng-1", "exploitation")
        self.engine = ExecutionEngine(
            ScopeGate(ScopeDefinition(domains=["example.com"]), enforce_ports=False),
            _Registry(self.adapter), self.bus, runbook=_Runbook(), memory_manager=mem,
            gatekeeper=self.gatekeeper, ledger=self.ledger, retry_delay=0,
        )

    def tearDown(self):
        EventBus.reset()
        super().tearDown()

    def run_task(self, capability, **opts):
        phase = "exploitation" if capability == "exploitation" else "recon"
        task = Task(capability=capability, target="example.com", phase=phase,
                    engagement_id="eng-1", options=opts)
        return asyncio.run(self.engine.execute_task(task))

    def broken(self):
        return mock.patch.object(self.ledger, "_write_pending", side_effect=OSError("ledger down"))

    def test_start_is_audited_before_the_tool_runs(self):
        self.assertEqual(self.run_task("subdomain_enum").status, "zero_results")
        events = [json.loads(l)["event"] for l in _lines(self.path)]
        self.assertLess(events.index("operation_started"), events.index("tool_operation"))
        self.assertTrue(verify_ledger(self.path).ok)

    def test_privileged_task_does_not_run_when_audit_is_unavailable(self):
        with self.broken():
            result = self.run_task("exploitation", port=80, path="/")
        self.assertEqual(result.status, "audit_blocked")
        self.assertEqual(self.adapter.executed, 0, "a privileged tool must never run unaudited")
        self.assertIn("unavailable", result.error)
        self.assertEqual(self.engine.audit_health()["state"], "degraded")

    def test_privileged_task_runs_once_audit_is_back(self):
        with self.broken():
            self.assertEqual(self.run_task("exploitation", port=80, path="/").status, "audit_blocked")
        result = self.run_task("exploitation", port=80, path="/")
        self.assertNotEqual(result.status, "audit_blocked")
        self.assertEqual(self.adapter.executed, 1)

    def test_non_privileged_task_continues_but_audit_is_visibly_degraded(self):
        with self.broken():
            result = self.run_task("subdomain_enum")
            self.assertEqual(result.status, "zero_results")
            self.assertEqual(self.adapter.executed, 1)
            health = self.engine.audit_health()
            self.assertEqual(health["state"], "degraded")
            self.assertGreaterEqual(health["buffered"], 2)  # operation_started + tool_operation, held
        self.assertEqual([e.type for e in self.events], [AUDIT_DEGRADED])
        # On recovery the held records are written, in order, and the chain verifies.
        self.run_task("subdomain_enum")
        self.assertEqual(self.engine.audit_health()["state"], "ok")
        self.assertEqual([e.type for e in self.events], [AUDIT_DEGRADED, AUDIT_RECOVERED])
        report = verify_ledger(self.path)
        self.assertTrue(report.ok, report.errors)
        started = [json.loads(l) for l in _lines(self.path) if '"operation_started"' in l]
        self.assertEqual(len(started), 2)

    def test_task_events_report_degraded_audit(self):
        from redops.core.events import TASK_COMPLETED
        seen = []
        self.bus.subscribe(TASK_COMPLETED, seen.append)
        with self.broken():
            self.run_task("subdomain_enum")
        self.assertTrue(seen[0].payload["audit_degraded"])

    def test_runbook_gates_also_fail_closed(self):
        self.engine._runbook = NS(opsec_level="NORMAL", gates=["recon"])
        with self.broken():
            self.assertEqual(self.run_task("subdomain_enum").status, "audit_blocked")
        self.assertEqual(self.adapter.executed, 0)

    def test_no_ledger_means_audit_disabled_not_blocked(self):
        engine = ExecutionEngine(ScopeGate(ScopeDefinition(domains=["example.com"]), enforce_ports=False),
                                 _Registry(self.adapter), self.bus, runbook=_Runbook())
        self.assertEqual(engine.audit_health()["state"], "disabled")
        self.assertFalse(engine.audit_degraded())

    def test_nested_option_secrets_never_reach_the_ledger(self):
        self.run_task("subdomain_enum", depth=2, headers={"Authorization": "Bearer s3cr3tvalue"},
                      auth={"password": "pw-12345"}, urls=["http://bob:pw-98765@example.com/?token=tok-555"])
        text = self.path.read_text()
        for secret in ("s3cr3tvalue", "pw-12345", "pw-98765", "tok-555", "bob:"):
            self.assertNotIn(secret, text, secret)
        self.assertIn('"depth":2', text)


class TestReportAndCli(_Tmp):
    def test_report_flags_a_degraded_or_failed_audit(self):
        engagement = NS(engagement_id="e", target="x", target_type="domain", runbook_id="r",
                        goal_description="g", started_at=None, completed_at=None)
        bad = {"health": {"state": "degraded", "failed_writes": 3, "buffered": 2, "dropped": 0},
               "verification": {"ok": False, "records": 4,
                                "errors": [{"line": 3, "kind": "hash_mismatch", "message": "edited"}]}}
        report = ReportBuilder().build(engagement, [], audit=bad)
        self.assertFalse(report.audit_ok)
        JsonReporter().write(report, self.dir / "r.json")
        MarkdownReporter().write(report, self.dir / "r.md")
        data = json.loads((self.dir / "r.json").read_text())
        md = (self.dir / "r.md").read_text()
        self.assertFalse(data["summary"]["audit_ok"])
        self.assertIn("do not treat this engagement as fully audited", md)
        self.assertIn("hash_mismatch", md)
        good = ReportBuilder().build(engagement, [], audit={"health": {"state": "ok"}, "verification": {"ok": True}})
        self.assertTrue(good.audit_ok)
        self.assertTrue(ReportBuilder().build(engagement, []).audit_ok)

    def test_verify_ledger_command(self):
        from redops.main import app
        self.filled = Ledger(self.path)
        for i in range(3):
            self.filled.emit("e", i=i)
        runner = CliRunner()
        ok = runner.invoke(app, ["verify-ledger", str(self.path)])
        self.assertEqual(ok.exit_code, 0, ok.output)
        self.path.write_text(self.path.read_text().replace('"i":1', '"i":5'))
        bad = runner.invoke(app, ["verify-ledger", str(self.path)])
        self.assertEqual(bad.exit_code, 1)
        self.assertIn("hash_mismatch", bad.output)


if __name__ == "__main__":
    unittest.main()
