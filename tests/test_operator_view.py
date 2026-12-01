"""Ticket 10: preflight plan, explicit confirmation, recorded approvals, and an operator view
that tells success, zero findings, partial, failed, timed out and cancelled apart."""
from __future__ import annotations

import asyncio
import json
import socket
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest import mock

from typer.testing import CliRunner

from redops.adapters.base import ToolAdapter
from redops.adapters.results import ErrorKind
from redops.config.settings import Settings
from redops.core.event_bus import EventBus
from redops.core.events import (
    AUDIT_DEGRADED, AUDIT_RECOVERED, BUDGET_HALTED, BUDGET_WARNING, GATE_REQUIRED, LLM_COMPLETED,
    OPERATOR_APPROVED, OPERATOR_DECLINED, TASK_COMPLETED, TASK_FAILED, TASK_STARTED, Event,
)
from redops.core.execution_engine import ExecutionEngine
from redops.core.memory_manager import MemoryManager
from redops.core.planner import Task
from redops.core.policy import GateKeeper
from redops.core.scope_gate import ScopeDefinition, ScopeGate
from redops.kernel.ledger import Ledger
from redops.operator_view import EngagementState, classify, verdict
from redops.orchestrator import RedOpsOrchestrator
from redops.preflight import (
    Confirmation, ConfirmationRequired, build_preflight, require_confirmation,
)
from redops.runbooks.library import RUNBOOKS


def _scope(**kw):
    kw.setdefault("domains", ["app.test"])
    return ScopeDefinition(**kw)


def _plan(runbook="full-pentest", target="app.test", **scope):
    return build_preflight(target=target, scope_definition=_scope(**scope), runbook=RUNBOOKS[runbook])


class TestPreflight(unittest.TestCase):
    def test_passive_runbook_needs_no_confirmation(self):
        p = _plan("passive-recon")
        self.assertFalse(p.requires_confirmation)
        self.assertEqual(p.active_capabilities, [])
        self.assertIn("Passive only", p.render())

    def test_active_runbook_requires_confirmation_and_lists_phases_and_gates(self):
        p = _plan("full-pentest")
        self.assertTrue(p.requires_confirmation)
        self.assertEqual([ph.phase for ph in p.phases],
                         ["recon", "scanning", "vuln_analysis", "exploitation", "post_exploitation"])
        self.assertEqual(p.gates, ["exploitation", "post_exploitation"])
        by = {ph.phase: ph for ph in p.phases}
        self.assertFalse(by["recon"].active)
        self.assertTrue(by["scanning"].active)
        self.assertTrue(by["exploitation"].gated)
        self.assertEqual({c.id: c.active for c in by["vuln_analysis"].capabilities}["cve_correlation"], False)
        text = p.render()
        for needle in ("ACTIVE", "needs approval", "app.test", "hard stop", "operator.log"):
            self.assertIn(needle, text)

    def test_runbook_gates_show_up(self):
        p = _plan("web-surface")
        self.assertIn("vuln_analysis", p.gates)

    def test_effective_ports_follow_the_scope_allowlist(self):
        p = _plan("full-pentest", allowed_ports=[443, 8443])
        caps = {c.id: c for ph in p.phases for c in ph.capabilities}
        self.assertEqual(caps["port_scan"].ports, "443,8443")
        self.assertIn("not in allowed_ports", caps["web_path_discovery"].blocked)  # default 80
        self.assertTrue(any("web_path_discovery" in w for w in p.warnings))
        self.assertEqual(_plan(allowed_ports=[80, 443]).blocked, [])

    def test_no_port_restriction_is_called_out(self):
        self.assertTrue(any("allowed_ports is empty" in w for w in _plan().warnings))

    def test_out_of_scope_target_is_flagged(self):
        p = _plan(target="evil.test")
        self.assertFalse(p.target_in_scope)
        self.assertTrue(p.target_rejection)
        self.assertIn("NO -", p.render())

    def test_cidr_target_shows_address_count(self):
        p = build_preflight(target="10.0.0.0/30", scope_definition=_scope(cidr_ranges=["10.0.0.0/24"], domains=[]),
                            runbook=RUNBOOKS["full-pentest"])
        self.assertIn("4 addresses", p.effective_hosts[0])

    def test_building_a_plan_sends_nothing(self):
        with mock.patch.object(socket.socket, "connect", side_effect=AssertionError("network used")), \
                mock.patch("socket.getaddrinfo", side_effect=AssertionError("dns used")):
            _plan("full-pentest")

    def test_digest_is_stable_and_changes_with_the_plan(self):
        self.assertEqual(_plan().digest, _plan().digest)
        self.assertNotEqual(_plan().digest, _plan(allowed_ports=[80]).digest)
        self.assertNotEqual(_plan().digest, _plan("web-surface").digest)

    def test_budget_and_ledger_come_from_settings(self):
        s = Settings(operator_log_path="custom.log.jsonl")
        s.cost_tracker.halt_at_usd = 2.0
        s.cost_tracker.warn_at_usd = 1.0
        p = build_preflight(target="app.test", scope_definition=_scope(), runbook=RUNBOOKS["web-surface"], settings=s)
        self.assertEqual(p.budget["halt_at_usd"], 2.0)
        self.assertEqual(p.audit["ledger_path"], "custom.log.jsonl")


class TestConfirmation(unittest.TestCase):
    def test_active_plan_without_confirmation_is_refused(self):
        with self.assertRaises(ConfirmationRequired) as cm:
            require_confirmation(_plan(), None)
        self.assertIs(cm.exception.plan.requires_confirmation, True)

    def test_confirmation_must_name_this_exact_plan(self):
        p = _plan()
        require_confirmation(p, Confirmation(p.digest))
        with self.assertRaises(ConfirmationRequired):
            require_confirmation(p, Confirmation(_plan(allowed_ports=[80]).digest))

    def test_passive_plan_needs_none(self):
        require_confirmation(_plan("passive-recon"), None)

    def test_runtime_refuses_before_anything_starts(self):
        from redops import runtime
        with tempfile.TemporaryDirectory() as d:
            s = Settings(database_path=f"{d}/e.sqlite3", operator_log_path=f"{d}/op.jsonl")
            s.memory.sqlite_path = f"{d}/k.db"
            with mock.patch.object(runtime, "get_settings", return_value=s), \
                    mock.patch.object(runtime, "RedOpsOrchestrator") as orch:
                with self.assertRaises(ConfirmationRequired):
                    runtime.run_engagement(
                        target="app.test", scope_definition=_scope(), scope_path=Path(d) / "s.yaml",
                        runbook="full-pentest", gate_handler=lambda e, o: None)
                orch.assert_not_called()
                self.assertFalse((Path(d) / "op.jsonl").exists(), "nothing may be audited as started")


class TestStatusClassification(unittest.TestCase):
    def test_every_outcome_has_a_distinct_label(self):
        labels = {s: classify(s)[0] for s in
                  ("success", "zero_results", "partial", "tool_error", "timeout", "cancelled")}
        self.assertEqual(len(set(labels.values())), 6)
        self.assertEqual(classify("partial")[1], "partial")
        self.assertEqual(classify("zero_results")[1], "ok")
        self.assertEqual(classify("timeout")[1], "timed_out")
        self.assertEqual(classify("cancelled")[1], "cancelled")

    def test_unknown_status_is_surfaced_not_hidden(self):
        label, kind = classify("brand_new_status")
        self.assertIn("brand_new_status", label)
        self.assertEqual(kind, "failed")


def _ev(bus, type_, payload, eng="e1"):
    bus.publish(Event(type=type_, engagement_id=eng, publisher="test", payload=payload))


class TestEngagementState(unittest.TestCase):
    def setUp(self):
        EventBus.reset()
        self.bus = EventBus.get_instance()
        self.state = EngagementState("e1")
        self.state.attach(self.bus)

    def finish(self, tid, status, cap="port_scan", **kw):
        _ev(self.bus, TASK_STARTED, {"task_id": tid, "capability": cap, "target": "app.test"})
        _ev(self.bus, TASK_COMPLETED if status in ("success", "zero_results", "partial") else TASK_FAILED,
            {"task_id": tid, "capability": cap, "status": status, **kw})

    def test_task_states_and_counts(self):
        _ev(self.bus, TASK_STARTED, {"task_id": "t0", "capability": "dns_resolution", "target": "x"})
        self.assertEqual(self.state.snapshot()["running"], ["t0"])
        self.finish("t1", "success", finding_count=3)
        self.finish("t2", "zero_results")
        self.finish("t3", "partial", attempted=10, failed=4, outcome="partial")
        self.finish("t4", "tool_error", reason="nmap crashed")
        self.finish("t5", "timeout")
        self.finish("t6", "cancelled")
        snap = self.state.snapshot()
        self.assertEqual(snap["counts"], {"running": 1, "ok": 2, "partial": 1, "failed": 1,
                                          "timed_out": 1, "cancelled": 1})
        text = "\n".join(self.state.summary_lines())
        self.assertIn("PARTIAL coverage (4/10 operations failed)", text)
        self.assertIn("TIMED OUT", text)
        self.assertIn("CANCELLED", text)
        self.assertIn("nmap crashed", text)

    def test_other_engagements_events_are_ignored(self):
        _ev(self.bus, TASK_STARTED, {"task_id": "x", "capability": "c", "target": "t"}, eng="other")
        self.assertEqual(self.state.tasks(), [])

    def test_budget_warning_and_halt_are_visible(self):
        _ev(self.bus, LLM_COMPLETED, {"estimated_cost_usd": 0.5})
        self.assertEqual(self.state.snapshot()["budget"]["spent_usd"], 0.5)
        _ev(self.bus, BUDGET_WARNING, {"spent_usd": 3.1, "warn_at_usd": 3.0, "halt_at_usd": 5.0})
        self.assertTrue(self.state.snapshot()["budget"]["warned"])
        _ev(self.bus, BUDGET_HALTED, {"spent_usd": 5.0, "halt_at_usd": 5.0, "reason": "hard limit reached",
                                      "refused_calls": 1})
        b = self.state.snapshot()["budget"]
        self.assertTrue(b["halted"])
        self.assertIn("BUDGET HALTED", "\n".join(self.state.summary_lines()))
        self.assertEqual(b["halt_reason"], "hard limit reached")

    def test_audit_degraded_then_recovered(self):
        _ev(self.bus, AUDIT_DEGRADED, {"last_error": "disk full"})
        self.assertEqual(self.state.snapshot()["audit"]["state"], "degraded")
        self.assertIn("AUDIT DEGRADED: disk full", "\n".join(self.state.summary_lines()))
        _ev(self.bus, AUDIT_RECOVERED, {})
        self.assertEqual(self.state.snapshot()["audit"]["state"], "ok")

    def test_gate_lifecycle_and_approval_record(self):
        _ev(self.bus, GATE_REQUIRED, {"phase": "exploitation", "capability": "exploitation", "task_id": "t9"})
        self.assertEqual([g["phase"] for g in self.state.snapshot()["pending_gates"]], ["exploitation"])
        _ev(self.bus, OPERATOR_APPROVED, {"phase": "exploitation", "decision": "approved", "actor": "alice",
                                          "task_ids": ["t9"], "capabilities": ["exploitation"]})
        snap = self.state.snapshot()
        self.assertEqual(snap["pending_gates"], [])
        self.assertEqual((snap["approvals"][0]["decision"], snap["approvals"][0]["task_ids"]),
                         ("approved", ["t9"]))
        _ev(self.bus, OPERATOR_DECLINED, {"phase": "post_exploitation"})
        self.assertEqual(self.state.snapshot()["approvals"][1]["decision"], "declined")

    def test_cancel_calls_the_bound_callback_from_any_thread(self):
        self.assertFalse(self.state.request_cancel("x"))  # nothing bound yet
        seen = []
        self.state.bind_cancel(seen.append)
        t = threading.Thread(target=lambda: self.state.request_cancel("operator (tui)"))
        t.start()
        t.join()
        self.assertEqual(seen, ["operator (tui)"])
        self.assertEqual(self.state.snapshot()["cancel_requested"], "operator (tui)")


class TestVerdict(unittest.TestCase):
    def test_clean_run_is_complete(self):
        self.assertEqual(verdict({"status": "complete", "incomplete_runs": []}), ("complete", []))

    def test_partial_run_is_never_called_complete(self):
        out, reasons = verdict({"status": "complete", "incomplete_runs": [
            {"capability": "port_scan", "tool": "nmap", "outcome": "partial", "failed": 2, "attempted": 5}]})
        self.assertEqual(out, "INCOMPLETE")
        self.assertIn("2/5", reasons[0])

    def test_each_degraded_condition_counts(self):
        for summary, needle in [
            ({"status": "complete", "audit": {"health": {"state": "degraded"}}}, "audit degraded"),
            ({"status": "complete", "audit": {"verification": {"ok": False}}}, "verification"),
            ({"status": "complete", "budget": {"halted": True}}, "budget halted"),
            ({"status": "complete", "provenance": {"integrity_failures": ["x"]}}, "integrity"),
            ({"status": "aborted"}, "aborted"),
        ]:
            out, reasons = verdict(summary)
            self.assertEqual(out, "INCOMPLETE", summary)
            self.assertTrue(any(needle in r for r in reasons), (needle, reasons))

    def test_failed_and_cancelled_tasks_make_the_run_incomplete(self):
        EventBus.reset()
        bus = EventBus.get_instance()
        st = EngagementState("e1")
        st.attach(bus)
        _ev(bus, TASK_FAILED, {"task_id": "a", "capability": "c", "status": "timeout"})
        _ev(bus, TASK_FAILED, {"task_id": "b", "capability": "c", "status": "cancelled"})
        out, reasons = verdict({"status": "complete"}, st)
        self.assertEqual(out, "INCOMPLETE")
        self.assertTrue(any("timed out" in r for r in reasons) and any("cancelled" in r for r in reasons))


class _Registry:
    def __init__(self, adapter): self.adapter = adapter
    def resolve(self, *a): return self.adapter


class _Behaving(ToolAdapter):
    name = "fixture"
    phase = "recon"
    requires_network = False
    timeout_seconds = 5

    def __init__(self, behaviour): self.behaviour = behaviour
    def prepare(self): pass
    def execute(self, target, options):
        self.behaviour(self)
        return subprocess.CompletedProcess([], 0, "", "")
    def capture_stdout(self, proc): return ""
    def capture_stderr(self, proc): return ""
    def parse(self, raw): return []
    def normalize(self, parsed): return []
    def produce_findings(self, normalized, engagement_id): return []
    def cleanup(self): pass


class TestStateFromRealEngine(unittest.TestCase):
    """The event payloads the engine publishes are what the view reads, on every path."""

    def run_one(self, behaviour, **task_kw):
        EventBus.reset()
        bus = EventBus.get_instance()
        state = EngagementState("e1")
        state.attach(bus)
        engine = ExecutionEngine(ScopeGate(ScopeDefinition(domains=["app.test"]), enforce_ports=False),
                                 _Registry(_Behaving(behaviour)), bus, retry_delay=0)
        kw = dict(capability="subdomain_enum", target="app.test", phase="recon", engagement_id="e1", options={})
        kw.update(task_kw)
        asyncio.run(engine.execute_task(Task(**kw)))
        return state.tasks()[-1]

    def test_zero_findings_partial_and_failed_are_distinguished(self):
        zero = self.run_one(lambda a: a.report.record_ok(2))
        partial = self.run_one(lambda a: (a.report.record_ok(2),
                                          a.report.record_failure(ErrorKind.NETWORK, "reset")))
        failed = self.run_one(lambda a: a.report.record_failure(ErrorKind.TOOL_MISSING, "no binary"))
        self.assertEqual((zero.kind, zero.label), ("ok", "success, zero findings"))
        self.assertEqual((partial.kind, partial.attempted, partial.failed), ("partial", 3, 1))
        self.assertEqual(failed.kind, "failed")
        self.assertEqual(len({zero.label, partial.label, failed.label}), 3)
        self.assertEqual(zero.capability, "subdomain_enum")

    def test_blocked_tasks_carry_capability_and_reason(self):
        out_of_scope = self.run_one(lambda a: None, target="evil.test")
        self.assertEqual((out_of_scope.kind, out_of_scope.capability), ("blocked", "subdomain_enum"))
        self.assertTrue(out_of_scope.reason)
        invalid = self.run_one(lambda a: None, phase="exploitation")
        self.assertEqual(invalid.status, "invalid_task")


class TestApprovalsAreRecordedAndTied(unittest.TestCase):
    def setUp(self):
        EventBus.reset()
        self.bus = EventBus.get_instance()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = Path(self.tmp.name) / "ledger.jsonl"
        self.gk = GateKeeper(self.bus)
        self.ledger = Ledger(self.log)

    def _orch(self):
        return NS(gatekeeper=self.gk, event_bus=self.bus, _audit=self.ledger)

    def test_decision_names_engagement_phase_and_waiting_tasks(self):
        _ev(self.bus, GATE_REQUIRED, {"phase": "exploitation", "capability": "exploitation", "task_id": "t1"})
        _ev(self.bus, GATE_REQUIRED, {"phase": "exploitation", "capability": "exploitation", "task_id": "t2"})
        RedOpsOrchestrator.approve_gate(self._orch(), "e1", "exploitation", actor="alice")
        (rec,) = self.gk.approvals("e1")
        self.assertEqual((rec.engagement_id, rec.phase, rec.decision, rec.actor),
                         ("e1", "exploitation", "approved", "alice"))
        self.assertEqual(set(rec.task_ids), {"t1", "t2"})
        self.assertEqual(rec.capabilities, ("exploitation",))
        self.assertTrue(self.gk.is_approved("e1", "exploitation"))
        self.assertFalse(self.gk.is_approved("e2", "exploitation"))
        self.assertEqual(self.gk.approvals("e2"), [])

    def test_declines_are_recorded_and_do_not_approve(self):
        _ev(self.bus, GATE_REQUIRED, {"phase": "exploitation", "capability": "exploitation", "task_id": "t1"})
        RedOpsOrchestrator.decline_gate(self._orch(), "e1", "exploitation")
        (rec,) = self.gk.approvals("e1")
        self.assertEqual((rec.decision, rec.actor), ("declined", "operator"))
        self.assertFalse(self.gk.is_approved("e1", "exploitation"))

    def test_decisions_reach_the_audit_ledger_with_their_task_links(self):
        _ev(self.bus, GATE_REQUIRED, {"phase": "exploitation", "capability": "exploitation", "task_id": "t1"})
        RedOpsOrchestrator.approve_gate(self._orch(), "e1", "exploitation")
        RedOpsOrchestrator.decline_gate(self._orch(), "e1", "post_exploitation")
        records = [json.loads(l) for l in self.log.read_text().splitlines() if l.strip()]
        text = json.dumps(records)
        self.assertIn(OPERATOR_APPROVED, text)
        self.assertIn(OPERATOR_DECLINED, text)
        approved = next(r for r in records if OPERATOR_APPROVED in json.dumps(r))
        self.assertIn("t1", json.dumps(approved))

    def test_engine_records_the_gate_decision_for_the_task(self):
        mem = MemoryManager(":memory:")
        mem.record_capability_run("web_param_discovery", "e1", status="success")
        adapter = _Behaving(lambda a: None)
        adapter.phase = "exploitation"
        engine = ExecutionEngine(ScopeGate(ScopeDefinition(domains=["app.test"]), enforce_ports=False),
                                 _Registry(adapter), self.bus, memory_manager=mem, gatekeeper=self.gk,
                                 ledger=self.ledger, retry_delay=0)
        task = Task(capability="exploitation", target="app.test", phase="exploitation",
                    engagement_id="e1", options={"port": 80, "path": "/"})
        self.assertEqual(asyncio.run(engine.execute_task(task)).status, "gate_blocked")
        self.gk.approve("e1", "exploitation")
        asyncio.run(engine.execute_task(Task(capability="exploitation", target="app.test", phase="exploitation",
                                             engagement_id="e1", options={"port": 80, "path": "/"})))
        decisions = [json.loads(l) for l in self.log.read_text().splitlines() if '"gate_decision"' in l]
        self.assertEqual([d["status"] for d in decisions if d.get("task_id")], ["not_approved"])
        self.assertTrue(all(d["engagement_id"] == "e1" for d in decisions))


def _settings(d: str) -> Settings:
    s = Settings(database_path=f"{d}/e.sqlite3", operator_log_path=f"{d}/op.jsonl")
    s.memory.sqlite_path = f"{d}/k.db"
    return s


class TestCli(unittest.TestCase):
    def setUp(self):
        import redops.main as main
        self.main = main
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = self.tmp.name
        self.scope = Path(self.d) / "scope.yaml"
        self.scope.write_text("domains: [app.test]\nallowed_ports: [80, 443]\n")
        s = _settings(self.d)
        p = mock.patch.object(main, "get_settings", return_value=s)
        p.start()
        self.addCleanup(p.stop)
        self.runner = CliRunner()

    def invoke(self, *args, **kw):
        return self.runner.invoke(self.main.app, list(args), **kw)

    def test_plan_prints_and_sends_nothing(self):
        with mock.patch("redops.runtime.run_engagement") as run:
            r = self.invoke("plan", "--target", "app.test", "--scope", str(self.scope))
        self.assertEqual(r.exit_code, 0, r.output)
        self.assertIn("ENGAGEMENT PLAN", r.output)
        self.assertIn("needs approval", r.output)
        run.assert_not_called()

    def test_plan_json_and_out_of_scope_exit_code(self):
        r = self.invoke("plan", "--target", "app.test", "--scope", str(self.scope), "--json")
        data = json.loads(r.output)
        self.assertEqual((data["target_in_scope"], data["requires_confirmation"]), (True, True))
        r = self.invoke("plan", "--target", "evil.test", "--scope", str(self.scope))
        self.assertEqual(r.exit_code, 1)

    def test_start_refuses_active_probes_without_confirmation_or_terminal(self):
        with mock.patch("redops.runtime.run_engagement") as run:
            r = self.invoke("start", "--target", "app.test", "--scope", str(self.scope))
        self.assertEqual(r.exit_code, 1)
        self.assertIn("explicit confirmation", r.output)
        run.assert_not_called()

    def test_start_with_yes_passes_a_confirmation_for_exactly_this_plan(self):
        summary = {"status": "complete", "total_findings": 0, "duration_seconds": 0.1, "incomplete_runs": []}
        with mock.patch("redops.runtime.run_engagement", return_value=summary) as run:
            r = self.invoke("start", "--target", "app.test", "--scope", str(self.scope), "--yes")
        self.assertEqual(r.exit_code, 0, r.output)
        conf = run.call_args.kwargs["confirmation"]
        plan = json.loads(self.invoke("plan", "--target", "app.test", "--scope", str(self.scope), "--json").output)
        self.assertEqual(conf.plan_digest, plan["digest"])
        self.assertIn("(complete)", r.output)
        self.assertIsInstance(run.call_args.kwargs["state"], EngagementState)

    def test_passive_runbook_starts_without_confirmation(self):
        summary = {"status": "complete", "total_findings": 0, "duration_seconds": 0.1, "incomplete_runs": []}
        with mock.patch("redops.runtime.run_engagement", return_value=summary) as run:
            r = self.invoke("start", "--target", "app.test", "--scope", str(self.scope),
                            "--runbook", "passive-recon")
        self.assertEqual(r.exit_code, 0, r.output)
        self.assertIsNone(run.call_args.kwargs["confirmation"])

    def test_interactive_decline_runs_nothing(self):
        with mock.patch("redops.runtime.run_engagement") as run, \
                mock.patch("redops.main._stdin_is_tty", return_value=True):
            r = self.invoke("start", "--target", "app.test", "--scope", str(self.scope), input="n\n")
        self.assertEqual(r.exit_code, 1)
        self.assertIn("nothing was run", r.output)
        run.assert_not_called()

    def test_partial_run_is_not_reported_as_complete(self):
        summary = {"status": "complete", "total_findings": 2, "duration_seconds": 1.0,
                   "incomplete_runs": [{"capability": "port_scan", "tool": "nmap", "outcome": "partial",
                                        "failed": 2, "attempted": 5}],
                   "budget": {"halted": True, "spent_usd": 5.0, "halt_at_usd": 5.0, "refused_calls": 3,
                              "halt_reason": "hard limit"}}
        with mock.patch("redops.runtime.run_engagement", return_value=summary):
            r = self.invoke("start", "--target", "app.test", "--scope", str(self.scope), "--yes")
        self.assertIn("(INCOMPLETE)", r.output)
        self.assertIn("NOT FULLY COMPLETE", r.output)
        self.assertIn("LLM BUDGET HALTED", r.output)
        self.assertNotIn("(complete)", r.output)

    def test_task_event_lines_use_distinct_labels(self):
        lines = []
        with mock.patch.object(self.main, "log_line", lambda lvl, msg: lines.append((lvl, msg))):
            for status, extra in (("success", {"finding_count": 2}), ("zero_results", {}),
                                  ("partial", {"attempted": 4, "failed": 1}), ("timeout", {}), ("cancelled", {})):
                self.main._cli_event_handler(Event(type=TASK_COMPLETED if status in ("success", "zero_results", "partial")
                                                   else TASK_FAILED, engagement_id="e", publisher="x",
                                                   payload={"capability": "port_scan", "status": status, **extra}))
        msgs = [m for _, m in lines]
        self.assertEqual(len(set(msgs)), 5)
        self.assertTrue(any("1/4 operations failed" in m for m in msgs))


class TestTui(unittest.IsolatedAsyncioTestCase):
    async def test_new_engagement_shows_the_plan_and_only_confirmed_runs_start(self):
        from redops.tui import app as tui
        plan = _plan("full-pentest")
        started = []
        with mock.patch.object(tui, "_load_engagements", return_value=[]), \
                mock.patch.object(tui, "plan_for", return_value=plan), \
                mock.patch.object(tui.EngagementsScreen, "start_run",
                                  lambda self, values, confirmation=None: started.append((values, confirmation))):
            app = tui.RedOpsApp()
            async with app.run_test(size=(140, 60)) as pilot:
                await pilot.pause()
                await pilot.press("n")
                await pilot.pause()
                app.screen.query_one("#target").value = "app.test"
                app.screen.query_one("#scope").value = "scope.yaml"
                await pilot.click("#start")
                await pilot.pause()
                self.assertIsInstance(app.screen, tui.PreflightModal)
                self.assertIn("ENGAGEMENT PLAN", str(app.screen.query_one("#plan-text").render()))
                await pilot.click("#cancel")
                await pilot.pause()
                self.assertEqual(started, [], "cancelling the preview must not start anything")
                await pilot.press("n")
                await pilot.pause()
                app.screen.query_one("#target").value = "app.test"
                app.screen.query_one("#scope").value = "scope.yaml"
                await pilot.click("#start")
                await pilot.pause()
                await pilot.click("#confirm")
                await pilot.pause()
        self.assertEqual(len(started), 1)
        self.assertEqual(started[0][1].plan_digest, plan.digest)

    async def test_out_of_scope_plan_cannot_be_confirmed(self):
        from redops.tui import app as tui
        with mock.patch.object(tui, "_load_engagements", return_value=[]):
            app = tui.RedOpsApp()
            async with app.run_test(size=(140, 60)) as pilot:
                await app.push_screen(tui.PreflightModal(_plan(target="evil.test")))
                await pilot.pause()
                self.assertTrue(app.screen.query_one("#confirm").disabled)

    async def test_engagement_screen_shows_task_states_budget_and_cancels(self):
        from redops.tui import app as tui
        EventBus.reset()
        bus = EventBus.get_instance()
        state = EngagementState("eng-1")
        state.attach(bus)
        cancelled = []
        state.bind_cancel(cancelled.append)
        _ev(bus, TASK_FAILED, {"task_id": "a", "capability": "port_scan", "status": "partial",
                               "attempted": 4, "failed": 1}, eng="eng-1")
        _ev(bus, TASK_FAILED, {"task_id": "b", "capability": "web_vuln_scan", "status": "timeout"}, eng="eng-1")
        _ev(bus, BUDGET_HALTED, {"spent_usd": 5.0, "halt_at_usd": 5.0, "reason": "hard limit"}, eng="eng-1")
        _ev(bus, AUDIT_DEGRADED, {"last_error": "disk full"}, eng="eng-1")
        tui.STATES["eng-1"] = state
        self.addCleanup(tui.STATES.pop, "eng-1", None)
        with mock.patch.object(tui, "_load_engagements", return_value=[]), \
                mock.patch.object(tui, "_load_findings", return_value=[]):
            app = tui.RedOpsApp()
            async with app.run_test(size=(140, 60)) as pilot:
                await app.push_screen(tui.EngagementScreen("eng-1"))
                await pilot.pause()
                rows = [tuple(str(c) for c in app.screen.query_one("#tasks").get_row_at(i)) for i in range(2)]
                self.assertEqual({r[1] for r in rows}, {"PARTIAL coverage", "TIMED OUT"})
                status = str(app.screen.query_one("#status").render())
                self.assertIn("BUDGET HALTED", status)
                self.assertIn("DEGRADED", status)
                await pilot.press("c")
                await pilot.pause()
        self.assertEqual(cancelled, ["operator (tui)"])


if __name__ == "__main__":
    unittest.main()
