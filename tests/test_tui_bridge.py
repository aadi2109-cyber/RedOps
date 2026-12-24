"""The Python side of the OpenTUI front end (redops/tui/bridge.py).

The operator-facing safety rules (plan digest confirmation, scope refusal, recorded
gate decisions, cancel, never calling a partial run complete) are enforced here, so they are
tested here, against the real preflight/EngagementState/GateQueue code and a stub run function.
"""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from redops.config.settings import Settings
from redops.core import events as E
from redops.core.event_bus import EventBus
from redops.core.events import Event
from redops.preflight import ConfirmationRequired, Confirmation
from redops.tui import bridge as B


def _settings(d: str) -> Settings:
    s = Settings(database_path=f"{d}/e.sqlite3", operator_log_path=f"{d}/op.jsonl", reports_dir=f"{d}/engagements")
    s.memory.sqlite_path = f"{d}/k.db"
    return s


class BridgeCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = self.tmp.name
        self.scope = Path(self.d) / "scope.yaml"
        self.scope.write_text("domains: [app.test]\nallowed_ports: [80, 443]\n")
        p = mock.patch.object(B, "_settings", return_value=_settings(self.d))
        p.start()
        self.addCleanup(p.stop)
        for target in ("redops.config.get_settings", "redops.runtime.get_settings", "redops.main.get_settings"):
            q = mock.patch(target, return_value=_settings(self.d))
            q.start()
            self.addCleanup(q.stop)
        self.pushes: list[dict] = []
        self.finished = threading.Event()

        def write(obj):
            self.pushes.append(obj)
            if obj.get("push") == "run_finished":
                self.finished.set()
        self.write = write

    def bridge(self, run_fn=None):
        return B.Bridge(self.write, run_fn=run_fn)

    def plan(self, br, target="app.test", runbook="full-pentest"):
        return br.m_plan(target=target, scope=str(self.scope), runbook=runbook)

    def wait_run(self):
        self.assertTrue(self.finished.wait(10), "run did not finish")
        self.finished.clear()


class TestPlanAndStart(BridgeCase):
    def test_plan_sends_nothing_and_returns_digest_and_text(self):
        called = []
        br = self.bridge(lambda **kw: called.append(kw))
        p = self.plan(br)
        self.assertTrue(p["requires_confirmation"])
        self.assertTrue(p["target_in_scope"])
        self.assertIn("ENGAGEMENT PLAN", p["text"])
        self.assertEqual(p["digest"], p["plan"]["digest"])
        self.assertEqual(called, [])

    def test_active_plan_is_refused_without_explicit_confirmation(self):
        called = []
        br = self.bridge(lambda **kw: called.append(kw))
        p = self.plan(br)
        with self.assertRaisesRegex(ValueError, "explicit confirmation"):
            br.m_start(p["digest"], confirmed=False)
        self.assertEqual(called, [])
        self.assertEqual(br.runs, {})

    def test_unknown_digest_is_refused(self):
        br = self.bridge(lambda **kw: None)
        with self.assertRaisesRegex(ValueError, "unknown plan"):
            br.m_start("0" * 64, confirmed=True)

    def test_out_of_scope_target_cannot_start_even_when_confirmed(self):
        called = []
        br = self.bridge(lambda **kw: called.append(kw))
        p = self.plan(br, target="evil.test")
        self.assertFalse(p["target_in_scope"])
        with self.assertRaisesRegex(ValueError, "out of scope"):
            br.m_start(p["digest"], confirmed=True)
        self.assertEqual(called, [])

    def test_confirmed_start_runs_with_a_confirmation_for_exactly_that_plan(self):
        seen = {}

        def run_fn(**kw):
            seen.update(kw)
            return {"status": "complete", "total_findings": 0, "duration_seconds": 0.1, "incomplete_runs": []}
        br = self.bridge(run_fn)
        p = self.plan(br)
        eid = br.m_start(p["digest"], confirmed=True)["engagement_id"]
        self.wait_run()
        self.assertIsInstance(seen["confirmation"], Confirmation)
        self.assertEqual(seen["confirmation"].plan_digest, p["digest"])
        self.assertEqual(seen["confirmation"].confirmed_by, B.ACTOR)
        self.assertEqual(seen["engagement_id"], eid)
        self.assertEqual(seen["runbook"], "full-pentest")
        self.assertIs(seen["state"], br.runs[eid].state)

    def test_one_confirmation_starts_one_run(self):
        br = self.bridge(lambda **kw: {"status": "complete", "incomplete_runs": []})
        p = self.plan(br)
        br.m_start(p["digest"], confirmed=True)
        self.wait_run()
        with self.assertRaisesRegex(ValueError, "unknown plan"):
            br.m_start(p["digest"], confirmed=True)

    def test_second_run_is_refused_while_one_is_running(self):
        release = threading.Event()

        def run_fn(**kw):
            release.wait(10)
            return {"status": "complete", "incomplete_runs": []}
        br = self.bridge(run_fn)
        br.m_start(self.plan(br)["digest"], confirmed=True)
        self.addCleanup(release.set)
        with self.assertRaisesRegex(ValueError, "already running"):
            br.m_start(self.plan(br)["digest"], confirmed=True)
        release.set()
        self.wait_run()

    def test_the_runtime_still_refuses_a_stale_confirmation(self):
        """The real run_engagement recomputes the plan; a digest that no longer matches is refused."""
        from redops.preflight import build_preflight, require_confirmation
        from redops.runbooks.library import RUNBOOKS
        from redops.core.scope_gate import ScopeDefinition
        plan = build_preflight(target="app.test", scope_definition=ScopeDefinition(domains=["app.test"]),
                               runbook=RUNBOOKS["full-pentest"])
        with self.assertRaises(ConfirmationRequired):
            require_confirmation(plan, Confirmation("stale-digest", B.ACTOR))

    def test_passive_plan_starts_without_confirmation(self):
        seen = {}

        def run_fn(**kw):
            seen.update(kw)
            return {"status": "complete", "incomplete_runs": []}
        br = self.bridge(run_fn)
        p = self.plan(br, runbook="passive-recon")
        self.assertFalse(p["requires_confirmation"])
        br.m_start(p["digest"], confirmed=False)
        self.wait_run()
        self.assertIsNone(seen["confirmation"])


class TestRunOutcome(BridgeCase):
    def finish(self, summary=None, exc=None, emit=None):
        def run_fn(**kw):
            if emit:
                emit(kw)
            if exc:
                raise exc
            return summary
        br = self.bridge(run_fn)
        eid = br.m_start(self.plan(br)["digest"], confirmed=True)["engagement_id"]
        self.wait_run()
        return br, eid, [p for p in self.pushes if p.get("push") == "run_finished"][-1]["data"]

    def test_clean_run_is_complete(self):
        br, eid, data = self.finish({"status": "complete", "incomplete_runs": []})
        self.assertEqual(data["outcome"], "complete")

    def test_partial_failed_degraded_or_halted_run_is_never_complete(self):
        summary = {"status": "complete", "incomplete_runs": [
            {"capability": "port_scan", "tool": "nmap", "outcome": "partial", "failed": 2, "attempted": 5}],
            "audit": {"health": {"state": "degraded"}}, "budget": {"halted": True}}
        br, eid, data = self.finish(summary)
        self.assertEqual(data["outcome"], "INCOMPLETE")
        reasons = " ".join(data["reasons"])
        self.assertIn("port_scan via nmap = partial", reasons)
        self.assertIn("audit degraded", reasons)
        self.assertIn("LLM budget halted", reasons)
        snap = br.m_snapshot(eid)
        self.assertEqual(snap["outcome"], "INCOMPLETE")

    def test_cancelled_engagement_is_incomplete(self):
        _, _, data = self.finish({"status": "cancelled", "incomplete_runs": []})
        self.assertEqual(data["outcome"], "INCOMPLETE")
        self.assertTrue(any("cancelled" in r for r in data["reasons"]))

    def test_exception_in_the_run_is_reported_as_failed(self):
        br, eid, data = self.finish(exc=RuntimeError("boom"))
        self.assertEqual(data["outcome"], "failed")
        self.assertIn("boom", " ".join(data["reasons"]))
        self.assertEqual(br.m_snapshot(eid)["outcome"], "failed")

    def test_failed_and_timed_out_tasks_make_a_clean_summary_incomplete(self):
        def emit(kw):
            state = kw["state"]
            EventBus.reset()
            state.engagement_id = kw["engagement_id"]
            state.attach(EventBus.get_instance())
            EventBus.get_instance().publish(Event(type=E.TASK_FAILED, engagement_id=kw["engagement_id"], publisher="t",
                                                  payload={"task_id": "a", "capability": "web_vuln_scan", "status": "timeout"}))
        _, _, data = self.finish({"status": "complete", "incomplete_runs": []}, emit=emit)
        self.assertEqual(data["outcome"], "INCOMPLETE")
        self.assertIn("1 task(s) timed out", data["reasons"])


class TestGatesCancelSteer(BridgeCase):
    def hold_run(self, br, started):
        release = threading.Event()

        def run_fn(**kw):
            started.append(kw)
            release.wait(10)
            return {"status": "complete", "incomplete_runs": []}
        br.run_fn = run_fn
        self.addCleanup(release.set)
        return release

    def test_gate_raised_by_the_run_is_pushed_then_approval_records_the_actor(self):
        br = self.bridge()
        started: list = []
        release = self.hold_run(br, started)
        eid = br.m_start(self.plan(br)["digest"], confirmed=True)["engagement_id"]
        while not started:
            time.sleep(0.01)
        orch = mock.MagicMock()
        started[0]["gate_handler"](Event(type=E.GATE_REQUIRED, engagement_id=eid, publisher="x",
                                         payload={"phase": "exploitation", "reason": "needs approval"}), orch)
        self.assertEqual(br.m_snapshot(eid)["gates"], [{"phase": "exploitation", "reason": "needs approval"}])
        self.assertTrue(any(p.get("push") == "gate" for p in self.pushes))
        out = br.m_decide(eid, "exploitation", True)
        self.assertEqual(out["decision"], "approved")
        orch.approve_gate.assert_called_once_with(eid, "exploitation", actor=B.ACTOR)
        self.assertEqual(br.m_snapshot(eid)["gates"], [])
        release.set()
        self.wait_run()

    def test_a_gate_left_unanswered_is_dropped_when_the_run_ends(self):
        br = self.bridge()
        started: list = []
        release = self.hold_run(br, started)
        eid = br.m_start(self.plan(br)["digest"], confirmed=True)["engagement_id"]
        while not started:
            time.sleep(0.01)
        started[0]["gate_handler"](Event(type=E.GATE_REQUIRED, engagement_id=eid, publisher="x",
                                         payload={"phase": "exploitation", "reason": "r"}), mock.MagicMock())
        release.set()
        self.wait_run()
        self.assertEqual(br.m_snapshot(eid)["gates"], [])
        with self.assertRaisesRegex(ValueError, "no gate pending"):
            br.m_decide(eid, "exploitation", True)

    def test_decline_does_not_abort_and_unknown_gate_is_an_error(self):
        br = self.bridge()
        started: list = []
        release = self.hold_run(br, started)
        eid = br.m_start(self.plan(br)["digest"], confirmed=True)["engagement_id"]
        while not started:
            time.sleep(0.01)
        orch = mock.MagicMock()
        started[0]["gate_handler"](Event(type=E.GATE_REQUIRED, engagement_id=eid, publisher="x",
                                         payload={"phase": "exploitation", "reason": "r"}), orch)
        br.m_decide(eid, "exploitation", False)
        orch.decline_gate.assert_called_once_with(eid, "exploitation", actor=B.ACTOR)
        orch.abort.assert_not_called()
        with self.assertRaisesRegex(ValueError, "no gate pending"):
            br.m_decide(eid, "exploitation", True)
        release.set()
        self.wait_run()

    def test_cancel_goes_through_the_engagement_state(self):
        br = self.bridge()
        started: list = []
        release = self.hold_run(br, started)
        eid = br.m_start(self.plan(br)["digest"], confirmed=True)["engagement_id"]
        while not started:
            time.sleep(0.01)
        cancelled = []
        br.runs[eid].state.bind_cancel(cancelled.append)
        br.m_cancel(eid)
        self.assertEqual(cancelled, ["operator (tui)"])
        self.assertEqual(br.m_snapshot(eid)["cancel_requested"], "operator (tui)")
        release.set()
        self.wait_run()
        with self.assertRaisesRegex(ValueError, "nothing running"):
            br.m_cancel(eid)

    def test_steer_publishes_the_guide_event_for_a_running_run_only(self):
        br = self.bridge()
        started: list = []
        release = self.hold_run(br, started)
        eid = br.m_start(self.plan(br)["digest"], confirmed=True)["engagement_id"]
        while not started:
            time.sleep(0.01)
        EventBus.reset()
        got: list = []
        EventBus.get_instance().subscribe(E.OPERATOR_GUIDED, got.append)
        br.m_steer(eid, "focus on /graphql")
        self.assertEqual(got[0].payload["instruction"], "focus on /graphql")
        self.assertEqual(got[0].engagement_id, eid)
        with self.assertRaisesRegex(ValueError, "empty"):
            br.m_steer(eid, "  ")
        release.set()
        self.wait_run()
        with self.assertRaisesRegex(ValueError, "running"):
            br.m_steer(eid, "late")


class TestSnapshotAndStream(BridgeCase):
    def test_snapshot_folds_task_states_budget_and_audit_and_phases(self):
        br = self.bridge()
        started: list = []
        release = threading.Event()
        self.addCleanup(release.set)

        def run_fn(**kw):
            started.append(kw)
            release.wait(10)
            return {"status": "complete", "incomplete_runs": []}
        br.run_fn = run_fn
        eid = br.m_start(self.plan(br)["digest"], confirmed=True)["engagement_id"]
        while not started:
            time.sleep(0.01)
        EventBus.reset()
        bus = EventBus.get_instance()
        st = br.runs[eid].state
        st.attach(bus)
        for tid, cap, status in (("a", "dns_resolution", "success"), ("b", "port_scan", "partial"),
                                 ("c", "web_vuln_scan", "timeout")):
            bus.publish(Event(type=E.TASK_STARTED, engagement_id=eid, publisher="t",
                              payload={"task_id": tid, "capability": cap, "target": "app.test"}))
            if tid != "c":
                bus.publish(Event(type=E.TASK_COMPLETED, engagement_id=eid, publisher="t",
                                  payload={"task_id": tid, "capability": cap, "status": status,
                                           "attempted": 4, "failed": 1}))
        bus.publish(Event(type=E.TASK_FAILED, engagement_id=eid, publisher="t",
                          payload={"task_id": "c", "capability": "web_vuln_scan", "status": "timeout"}))
        bus.publish(Event(type=E.BUDGET_HALTED, engagement_id=eid, publisher="t",
                          payload={"spent_usd": 5.0, "halt_at_usd": 5.0, "reason": "hard limit"}))
        bus.publish(Event(type=E.AUDIT_DEGRADED, engagement_id=eid, publisher="t", payload={"last_error": "disk full"}))
        snap = br.m_snapshot(eid)
        self.assertEqual({t["label"] for t in snap["tasks"]}, {"success", "PARTIAL coverage", "TIMED OUT"})
        self.assertEqual(snap["budget"]["halted"], True)
        self.assertEqual(snap["audit"], {"state": "degraded", "detail": "disk full"})
        phases = {p["phase"]: p for p in snap["phases"]}
        self.assertEqual(phases["recon"]["state"], "DONE")
        self.assertFalse(phases["recon"]["incomplete"])
        self.assertEqual(phases["scanning"]["state"], "DONE")
        self.assertTrue(phases["scanning"]["incomplete"], "a partial scan must not look cleanly done")
        self.assertTrue(phases["vuln_analysis"]["incomplete"])
        self.assertEqual(phases["exploitation"]["state"], "QUEUED")
        release.set()
        self.wait_run()

    def test_phase_rows_gate_and_declined(self):
        rows = {r["phase"]: r for r in B.phase_rows(
            ["recon", "exploitation", "post_exploitation"], [],
            [{"phase": "exploitation", "capability": "x"}], [{"phase": "post_exploitation", "decision": "declined"}])}
        self.assertEqual(rows["exploitation"]["state"], "GATE")
        self.assertEqual(rows["post_exploitation"]["state"], "DECLINED")
        self.assertEqual(rows["recon"]["state"], "QUEUED")
        done = {r["phase"]: r["state"] for r in B.phase_rows(["recon", "scanning", "exploitation"], [], [], [], finished=True)}
        self.assertEqual(set(done.values()), {"SKIPPED"})

    def test_answered_gate_is_not_shown_again_and_declined_phase_says_declined(self):
        # the engine re-raises the gate of a declined phase on every attempt; the kill chain
        # takes pending gates from the operator's queue, so none is passed here
        blocked = [{"capability": "web_vuln_scan", "kind": "blocked"}, {"capability": "web_vuln_scan", "kind": "blocked"}]
        rows = {r["phase"]: r for r in B.phase_rows(
            ["scanning", "vuln_analysis"], [{"capability": "port_scan", "kind": "ok"}] + blocked, [],
            [{"phase": "vuln_analysis", "decision": "declined"}], finished=True)}
        self.assertEqual(rows["vuln_analysis"]["state"], "DECLINED")
        self.assertTrue(rows["vuln_analysis"]["incomplete"])
        self.assertEqual(rows["scanning"]["state"], "DONE")
        # approved, and the tasks ran: done, not GATE
        approved = {r["phase"]: r["state"] for r in B.phase_rows(
            ["vuln_analysis"], [{"capability": "web_vuln_scan", "kind": "ok"}], [],
            [{"phase": "vuln_analysis", "decision": "approved"}], finished=True)}
        self.assertEqual(approved["vuln_analysis"], "DONE")

    def test_kill_chain_lists_the_stages_the_plan_shows_for_the_target(self):
        from redops.preflight import planned_stages
        from redops.runbooks.library import get_runbook
        br = self.bridge()
        for target, runbook in (("10.0.0.5", "full-pentest"), ("app.test", "full-pentest"), ("10.0.0.5", "web-surface")):
            plan = self.plan(br, target=target, runbook=runbook)["plan"]
            phases, gates = planned_stages(get_runbook(runbook), target)
            self.assertEqual(phases, [p["phase"] for p in plan["phases"]], target)
            self.assertEqual(gates, plan["gates"], target)
        self.assertNotIn("recon", planned_stages(get_runbook("full-pentest"), "10.0.0.5")[0])
        self.assertEqual(planned_stages(get_runbook("full-pentest"), "10.0.0.5")[1], ["exploitation", "post_exploitation"])

    def test_objective_lines_name_the_objective_and_investigations_say_what_ran(self):
        names = {"o1": "Identify at least one exploitable vulnerability"}
        ev = lambda t, p: B.describe_event(Event(type=t, engagement_id="e", publisher="x", payload=p), names)
        self.assertEqual(ev(E.OBJECTIVE_COMPLETED, {"objective_id": "o1", "status": "COMPLETE"})[2],
                         "Identify at least one exploitable vulnerability completed")
        self.assertEqual(ev(E.INVESTIGATION_COMPLETED, {"finding_id": "abcdef123", "playbook": None})[2],
                         "finding abcdef12: no playbook applies")
        text = ev(E.INVESTIGATION_COMPLETED, {"finding_id": "f1", "playbook": "sqli_param", "new_status": "verified",
                                              "pending_approvals": ["detect_sqli"]})[2]
        self.assertEqual(text, "finding f1: playbook sqli_param -> verified · held for approval: detect_sqli")

    def test_event_stream_is_sequenced_tagged_and_counts_scope_denials(self):
        br = self.bridge()
        started: list = []
        release = threading.Event()
        self.addCleanup(release.set)

        def run_fn(**kw):
            started.append(kw)
            release.wait(10)
            return {"status": "complete", "incomplete_runs": []}
        br.run_fn = run_fn
        eid = br.m_start(self.plan(br)["digest"], confirmed=True)["engagement_id"]
        while not started:
            time.sleep(0.01)
        printer = started[0]["event_printer"]
        printer(Event(type=E.SCOPE_REJECTED, engagement_id=eid, publisher="x", payload={"target": "10.0.0.9:22", "reason": "out of scope"}))
        printer(Event(type=E.TASK_STARTED, engagement_id=eid, publisher="x", payload={"capability": "port_scan", "target": "app.test"}))
        printer(Event(type=E.TASK_STARTED, engagement_id="other", publisher="x", payload={"capability": "x"}))
        s = br.m_stream(eid)
        self.assertEqual([e["tag"] for e in s["events"]], ["SCOPE:DENY", "EXEC"])
        self.assertEqual(s["events"][0]["level"], "error")
        self.assertEqual([e["seq"] for e in s["events"]], [1, 2])
        self.assertEqual(br.m_stream(eid, after=1)["events"][0]["tag"], "EXEC")
        self.assertEqual(br.m_snapshot(eid)["scope_denials"], 1)
        release.set()
        self.wait_run()

    def test_a_failed_objective_is_shown_as_failed_with_its_reason(self):
        def d(status, reason=""):
            return B.describe_event(Event(type=E.OBJECTIVE_COMPLETED, engagement_id="e", publisher="x",
                                          payload={"objective_id": "o1", "status": status, "reason": reason}))
        self.assertEqual(d("COMPLETE"), ("OBJECTIVE", "info", "o1 completed"))
        tag, level, text = d("FAILED", "No successful tool runs (0 attempted: none)")
        self.assertEqual((tag, level), ("OBJECTIVE", "error"))
        self.assertEqual(text, "o1 FAILED: No successful tool runs (0 attempted: none)")

    def test_skipped_objective_is_not_shown_as_completed(self):
        tag, level, text = B.describe_event(Event(type=E.OBJECTIVE_COMPLETED, engagement_id="e", publisher="x",
                                                  payload={"objective_id": "o1", "status": "SKIPPED",
                                                           "reason": "operator skipped"}))
        self.assertEqual((tag, level, text), ("OBJECTIVE", "warn", "o1 skipped (operator skipped)"))

    def test_a_failed_llm_call_shows_its_cause_not_call_done(self):
        def d(**extra):
            return B.describe_event(Event(type=E.LLM_COMPLETED, engagement_id="e", publisher="x",
                                          payload={"model": "m1", **extra}))
        self.assertEqual(d(), ("AGENT", "info", "m1 call done"))
        self.assertEqual(d(error="RuntimeError: no API key"),
                         ("AGENT", "error", "m1 call failed: RuntimeError: no API key"))

    def test_describe_event_never_drops_unknown_types(self):
        tag, level, text = B.describe_event(Event(type="SomethingNew", engagement_id="e", publisher="x", payload={"a": 1}))
        self.assertEqual(tag, "SOMETHINGNEW")
        self.assertIn('"a": 1', text)

    def test_describe_event_labels_partial_failed_and_ok_tasks_differently(self):
        def d(status, t=E.TASK_COMPLETED):
            return B.describe_event(Event(type=t, engagement_id="e", publisher="x",
                                          payload={"capability": "port_scan", "status": status, "attempted": 4, "failed": 1}))
        self.assertEqual(d("success")[1], "ok")
        self.assertEqual(d("partial")[1], "warn")
        self.assertIn("1/4 operations failed", d("partial")[2])
        self.assertEqual(d("timeout", E.TASK_FAILED)[1], "error")
        self.assertEqual(d("cancelled", E.TASK_FAILED)[1], "error")

    def test_past_engagement_stream_comes_from_the_ledger(self):
        (Path(self.d) / "op.jsonl").write_text(
            json.dumps({"seq": 1, "event": "gate_decision", "timestamp": "2026-12-01T01:02:03+00:00",
                        "engagement_id": "eng-old", "gate": "exploitation", "status": "approved"}) + "\n"
            + json.dumps({"seq": 2, "event": "tool_operation", "engagement_id": "other"}) + "\n")
        s = self.bridge().m_stream("eng-old")
        self.assertFalse(s["live"])
        self.assertEqual([e["tag"] for e in s["events"]], ["GATE_DECISION"])


class TestAudit(BridgeCase):
    def test_audit_verifies_the_real_ledger_and_flags_tampering(self):
        from redops.kernel.ledger import Ledger
        led = Ledger(Path(self.d) / "op.jsonl")
        led.emit("tool_operation", operation_id="1", tool="nmap")
        led.emit("tool_operation", operation_id="2", tool="nmap")
        led.flush()
        br = self.bridge()
        self.assertTrue(br.m_audit()["verification"]["ok"])
        path = Path(self.d) / "op.jsonl"
        lines = path.read_text().splitlines()
        rec = json.loads(lines[0])
        rec["tool"] = "tampered"
        lines[0] = json.dumps(rec)
        path.write_text("\n".join(lines) + "\n")
        out = br.m_audit()
        self.assertFalse(out["verification"]["ok"])
        self.assertTrue(out["verification"]["errors"])

    def test_missing_ledger_is_reported_as_missing_not_verified(self):
        out = self.bridge().m_audit()
        self.assertTrue(out["verification"]["missing"])


class TestFindingsAndExport(BridgeCase):
    """The Findings page reads the same grouping the handoff report uses, and `export` writes it."""

    def seed(self, engagement_id="eng-1"):
        from redops.core.memory_manager import MemoryManager
        from redops.models.finding import Finding
        from redops.persistence import KERNEL, store_path
        mm = MemoryManager(db_path=store_path(_settings(self.d), KERNEL))
        mm.write_finding(Finding(engagement_id=engagement_id, phase="scanning", title="10.0.0.5:22/tcp (ssh)",
                                 type="open_port", target="10.0.0.5", port=22,
                                 evidence={"service": "ssh", "version": "OpenSSH 9", "protocol": "tcp"}))
        mm.write_finding(Finding(engagement_id=engagement_id, phase="vuln_analysis", title="Reflected XSS",
                                 severity="high", type="vulnerability", target="10.0.0.5", port=8080, path="/q",
                                 description="q is reflected", evidence={"param": "q", "payload": "x" * 5000}))
        mm.write_finding(Finding(engagement_id="eng-other", phase="scanning", title="not ours", type="open_port"))
        mm.close()

    def test_findings_are_grouped_and_carry_evidence(self):
        self.seed()
        out = self.bridge().m_findings("eng-1")
        self.assertEqual([f["title"] for f in out["issues"]], ["Reflected XSS"])
        self.assertEqual([f["port"] for f in out["surface"]], [22])
        xss = out["issues"][0]
        self.assertEqual(xss["location"], "10.0.0.5:8080/q")
        self.assertIn('"param": "q"', xss["evidence_text"])
        self.assertTrue(xss["evidence_truncated"])           # the 5000-char payload is cut for the wire
        self.assertLessEqual(len(xss["evidence_text"]), 3000)
        self.assertNotIn("evidence", xss)                    # the raw dict is not sent as well

    def test_findings_need_an_engagement(self):
        r = self.bridge().handle({"id": 1, "method": "findings", "params": {"engagement_id": ""}})
        self.assertIn("no engagement selected", r["error"])

    def test_export_writes_the_package_and_names_it(self):
        self.seed()
        out = self.bridge().m_export("eng-1")
        self.assertEqual((out["issues"], out["surface"]), (1, 1))
        folder = Path(self.d) / "engagements" / "eng-1"
        self.assertEqual(Path(out["dir"]), folder)
        self.assertIn("Reflected XSS", (folder / "report.md").read_text())
        self.assertEqual(json.loads((folder / "findings.json").read_text())["schema"], "redops.findings/1")

    def test_an_engagement_id_cannot_leave_the_reports_folder(self):
        for bad in ("../x", "a/b", "..", "/etc"):
            r = self.bridge().handle({"id": 1, "method": "export", "params": {"engagement_id": bad}})
            self.assertIn("not a valid engagement id", r["error"], bad)
        self.assertFalse((Path(self.d) / "x").exists())


class TestProtocol(BridgeCase):
    def test_unknown_method_and_errors_come_back_as_error_responses(self):
        br = self.bridge()
        self.assertIn("unknown method", br.handle({"id": 1, "method": "nope"})["error"])
        r = br.handle({"id": 2, "method": "scope_preview", "params": {"path": "/does/not/exist.yaml"}})
        self.assertIn("scope file not found", r["error"])
        self.assertEqual(r["id"], 2)

    def test_serve_round_trip_over_streams(self):
        out = io.StringIO()
        stdin = io.StringIO(json.dumps({"id": 1, "method": "runbooks"}) + "\nnot json\n"
                            + json.dumps({"id": 2, "method": "shutdown"}) + "\n")
        B.serve(stdin, out)
        msgs = [json.loads(l) for l in out.getvalue().splitlines()]
        self.assertEqual(msgs[0]["push"], "ready")
        self.assertIn("full-pentest", [r["id"] for r in msgs[1]["result"]])
        self.assertIn("bad json", msgs[2]["error"])
        self.assertEqual(msgs[3], {"id": 2, "result": {"bye": True}})

    def test_subprocess_keeps_stdout_clean_for_the_protocol(self):
        env = dict(os.environ, REDOPS_DATABASE_PATH=f"{self.d}/e.sqlite3", REDOPS_OPERATOR_LOG_PATH=f"{self.d}/op.jsonl")
        proc = subprocess.run(
            [sys.executable, "-m", "redops.tui.bridge"], env=env, cwd=self.d, text=True, capture_output=True, timeout=60,
            input=json.dumps({"id": 1, "method": "hello"}) + "\n" + json.dumps({"id": 2, "method": "shutdown"}) + "\n")
        lines = proc.stdout.splitlines()
        self.assertTrue(lines, proc.stderr)
        for line in lines:
            json.loads(line)  # every stdout line is a protocol message
        self.assertEqual(json.loads(lines[1])["result"]["protocol"], B.PROTOCOL_VERSION)
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
