"""Traffic analyzer in the web-surface / api-audit runbooks, and the operator prompt when a
capture is silent: CaptureSilent event, OperatorInputBroker, engine wait, CLI and TUI."""
from __future__ import annotations

import asyncio
import sqlite3
import json
import os
import pathlib
import tempfile
import threading
import time
import unittest
from unittest import mock

from redops.core.endpoint_model import TrafficStateStore
from redops.adapters.scanning.traffic_analyzer import TrafficAnalyzerAdapter
from redops.core import events as E
from redops.core.event_bus import EventBus
from redops.core.events import Event
from redops.core.execution_engine import ExecutionEngine
from redops.core.operator_input import (
    ABORT, CAPTURE_OPTIONS, IMPORT_HAR, NO_TRAFFIC_FOR_TARGET, NOT_CONFIGURED, SKIP, SOURCE_ERROR,
    WAIT, CaptureSilent, InvalidAnswer, OperatorInputBroker,
)
from redops.core.planner import Task
from redops.core.scope_gate import ScopeDefinition, ScopeGate
from redops.core.supervision import AdapterCancelled, CancelToken
from redops.core.traffic_sources import CaidoSource
from redops.runbooks.library import OBJECTIVE_TEMPLATE_MAP

AWS_KEY = "AKIAABCDEFGHIJKLMNOP"


def har(*urls, body=AWS_KEY):
    return {"log": {"entries": [
        {"request": {"method": "GET", "url": u, "headers": []},
         "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "text/html"}],
                      "content": {"text": body}}} for u in urls]}}


class _Audit:
    """The real hash-chained ledger, read back from disk."""

    def __init__(self, path):
        from redops.kernel.ledger import Ledger
        self.ledger = Ledger(path, fsync=False)

    def __getattr__(self, name):
        return getattr(self.ledger, name)

    def of(self, name):
        lines = self.ledger.path.read_text().splitlines() if self.ledger.path.exists() else []
        return [r for r in map(json.loads, lines) if r.get("event") == name]


class _Registry:
    def __init__(self, adapter):
        self.adapter = adapter

    def resolve(self, capability, target_type, opsec):
        return self.adapter


class _CaptureDir(unittest.TestCase):
    """Isolated capture directory and no Caido configured."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = pathlib.Path(self.tmp.name).resolve()
        env = {k: v for k, v in os.environ.items() if not k.startswith("REDOPS_CAIDO")}
        env["REDOPS_CAPTURE_DIR"] = str(self.dir)
        patcher = mock.patch.dict(os.environ, env, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def write_har(self, name, data):
        (self.dir / name).write_text(json.dumps(data))
        return name


# ── runbooks ─────────────────────────────────────────────────────────────────

class TestRunbookChains(unittest.TestCase):
    def test_web_surface_and_api_audit_run_the_analyzer_last(self):
        for rb in ("web-surface", "api-audit"):
            for tt in ("domain", "ip", "url"):
                chain = OBJECTIVE_TEMPLATE_MAP[rb][tt]
                self.assertEqual(chain[-1].capabilities, ["http_traffic_analysis", "client_asset_analysis"], (rb, tt))
                self.assertFalse(chain[-1].gate)
                caps = [c for o in chain[:-1] for c in o.capabilities]
                self.assertNotIn("http_traffic_analysis", caps, (rb, tt))

    def test_not_for_cidr_asn_or_other_runbooks(self):
        for rb in ("web-surface", "api-audit"):
            for tt in ("cidr", "asn"):
                caps = [c for o in OBJECTIVE_TEMPLATE_MAP[rb][tt] for c in o.capabilities]
                self.assertNotIn("http_traffic_analysis", caps, (rb, tt))
        for rb in ("full-pentest", "passive-recon"):
            for chain in OBJECTIVE_TEMPLATE_MAP[rb].values():
                self.assertNotIn("http_traffic_analysis", [c for o in chain for c in o.capabilities])

    def test_analyzer_objective_is_passive(self):
        from redops.core.capability_registry import get_capability
        cap = get_capability("http_traffic_analysis")
        self.assertEqual(cap.opsec_min, "SILENT")
        self.assertFalse(TrafficAnalyzerAdapter.requires_network)


# ── adapter ──────────────────────────────────────────────────────────────────

class TestAdapterSilence(_CaptureDir):
    def adapter(self, threshold=0.0, poll=0.01):
        return TrafficAnalyzerAdapter(silence_threshold_s=threshold, poll_interval_s=poll, watch_s=0)

    def test_not_configured(self):
        with self.assertRaises(CaptureSilent) as ctx:
            self.adapter().execute("app.test", {})
        self.assertEqual(ctx.exception.reason, NOT_CONFIGURED)
        self.assertEqual(ctx.exception.options, CAPTURE_OPTIONS)

    def test_har_without_target_traffic(self):
        self.write_har("other.har", har("https://other.example/"))
        with self.assertRaises(CaptureSilent) as ctx:
            self.adapter().execute("app.test", {"har_path": "other.har"})
        self.assertEqual(ctx.exception.reason, NO_TRAFFIC_FOR_TARGET)
        self.assertIn("1 request(s), none for app.test", ctx.exception.detail)

    def test_unreadable_har_is_a_source_error(self):
        (self.dir / "bad.har").write_text("{not json")
        with self.assertRaises(CaptureSilent) as ctx:
            self.adapter().execute("app.test", {"har_path": "bad.har"})
        self.assertEqual(ctx.exception.reason, SOURCE_ERROR)

    def caido_env(self):
        return mock.patch.dict(os.environ, {"REDOPS_CAIDO_URL": "http://127.0.0.1:9",
                                            "REDOPS_CAIDO_TOKEN": "tok-secret"})

    def test_caido_polled_until_the_silence_threshold(self):
        with self.caido_env(), mock.patch.object(CaidoSource, "fetch_since", return_value=([], None)) as fetch:
            started = time.monotonic()
            with self.assertRaises(CaptureSilent) as ctx:
                self.adapter(threshold=0.2, poll=0.05).execute("app.test", {})
            elapsed = time.monotonic() - started
        self.assertEqual(ctx.exception.reason, NO_TRAFFIC_FOR_TARGET)
        self.assertGreaterEqual(elapsed, 0.2)
        self.assertGreater(fetch.call_count, 2)
        self.assertGreaterEqual(ctx.exception.silence_s, 0.2)
        self.assertNotIn("tok-secret", ctx.exception.detail)

    def test_caido_traffic_arriving_during_the_wait_is_analyzed(self):
        from redops.core.traffic_analysis import Exchange
        hit = Exchange("GET", "https://app.test/", 200, [], [("Server", "nginx/1.18.0")])
        with self.caido_env(), mock.patch.object(CaidoSource, "fetch_since", side_effect=[([], None), ([], None), ([hit], "c1")]):
            a = self.adapter(threshold=5, poll=0.01)
            proc = a.execute("app.test", {})
        self.assertIn("server_version_disclosure", a.capture_stdout(proc))

    def test_caido_unreachable_is_a_source_error(self):
        with self.caido_env():
            with self.assertRaises(CaptureSilent) as ctx:
                self.adapter(threshold=5).execute("app.test", {})
        self.assertEqual(ctx.exception.reason, SOURCE_ERROR)

    def test_cancel_stops_the_wait(self):
        with self.caido_env(), mock.patch.object(CaidoSource, "fetch_since", return_value=([], None)):
            a = self.adapter(threshold=30, poll=5)
            a.cancel_token = CancelToken()
            threading.Timer(0.1, a.cancel_token.cancel, args=("user",)).start()
            started = time.monotonic()
            with self.assertRaises(AdapterCancelled):
                a.execute("app.test", {})
        self.assertLess(time.monotonic() - started, 3)

    def test_threshold_comes_from_settings(self):
        from redops.config.settings import Settings
        with mock.patch.dict(os.environ, {"REDOPS_CAPTURE_SILENCE_THRESHOLD_S": "45"}):
            s = Settings()
        self.assertEqual(s.capture_silence_threshold_s, 45)
        self.assertEqual(Settings().capture_silence_threshold_s, 120)
        with mock.patch("redops.config.get_settings", return_value=s):
            a = TrafficAnalyzerAdapter()
        self.assertEqual(a.silence_threshold_s, 45)
        self.assertGreater(a.timeout_seconds, 45)


# ── broker ───────────────────────────────────────────────────────────────────

class TestBroker(_CaptureDir):
    def setUp(self):
        super().setUp()
        EventBus.reset()
        self.bus = EventBus.get_instance()
        self.audit = _Audit(self.dir / "ledger.jsonl")
        self.broker = OperatorInputBroker(self.bus, audit=self.audit)
        self.seen = []
        for t in (E.CAPTURE_SILENT, E.OPERATOR_ANSWERED):
            self.bus.subscribe(t, self.seen.append)

    def ask(self, eid="eng-1"):
        return self.broker.ask(eid, CaptureSilent(NOT_CONFIGURED, "no capture"), task_id="t1",
                               capability="http_traffic_analysis", target="app.test")

    def test_ask_publishes_and_audits(self):
        q = self.ask()
        self.assertEqual([e.type for e in self.seen], [E.CAPTURE_SILENT])
        self.assertEqual(self.seen[0].payload["question_id"], q.id)
        self.assertEqual(self.seen[0].payload["options"], list(CAPTURE_OPTIONS))
        self.assertEqual(self.audit.of("operator_question")[0]["question_id"], q.id)
        self.assertEqual(self.broker.pending("eng-1"), [q])

    def test_answer_is_recorded_published_and_audited(self):
        q = self.ask()
        ans = self.broker.answer(q.id, "skip", actor="alice")
        self.assertEqual((ans.choice, ans.actor), (SKIP, "alice"))
        self.assertEqual(self.broker.pending(), [])
        self.assertEqual(self.seen[-1].type, E.OPERATOR_ANSWERED)
        rec = self.audit.of("operator_answer")[0]
        self.assertEqual((rec["choice"], rec["actor"], rec["question_id"]), ("skip", "alice", q.id))

    def test_invalid_answers_record_nothing(self):
        q = self.ask()
        outside = pathlib.Path(tempfile.mkdtemp()) / "x.har"
        outside.write_text("{}")
        for choice, value in (("maybe", ""), (IMPORT_HAR, ""), (IMPORT_HAR, str(outside)),
                              (IMPORT_HAR, "../x.har"), (IMPORT_HAR, "missing.har")):
            with self.assertRaises(InvalidAnswer, msg=(choice, value)):
                self.broker.answer(q.id, choice, value)
        self.assertEqual(self.broker.pending(), [q])
        self.assertEqual(self.audit.of("operator_answer"), [])
        with self.assertRaises(InvalidAnswer):
            self.broker.answer("q-unknown", SKIP)

    def test_har_answer_is_resolved_inside_the_capture_dir(self):
        self.write_har("t.har", har("https://app.test/"))
        q = self.ask()
        ans = self.broker.answer(q.id, IMPORT_HAR, "t.har")
        self.assertEqual(ans.value, str(self.dir / "t.har"))

    def test_second_answer_refused(self):
        q = self.ask()
        self.broker.answer(q.id, WAIT)
        with self.assertRaises(InvalidAnswer):
            self.broker.answer(q.id, SKIP)

    def test_engagement_abort_answers_open_questions(self):
        q1, q2 = self.ask("eng-1"), self.ask("eng-2")
        self.bus.publish(Event(type=E.OPERATOR_ABORTED, engagement_id="eng-1", publisher="x", payload={}))
        self.assertEqual(q1.answer.choice, ABORT)
        self.assertTrue(q1.answer.automatic)
        self.assertIsNone(q2.answer)

    def test_unknown_silence_reason_rejected(self):
        with self.assertRaises(ValueError):
            CaptureSilent("bored", "x")


# ── engine ───────────────────────────────────────────────────────────────────

class TestEngine(_CaptureDir):
    def setUp(self):
        super().setUp()
        EventBus.reset()
        self.bus = EventBus.get_instance()
        self.audit = _Audit(self.dir / "ledger.jsonl")
        self.broker = OperatorInputBroker(self.bus, audit=self.audit)
        db = str(self.dir / "state.db")
        self.adapter = TrafficAnalyzerAdapter(
            silence_threshold_s=0, poll_interval_s=0.01, watch_s=0,
            state_factory=lambda: TrafficStateStore(sqlite3.connect(db, isolation_level=None, check_same_thread=False)))
        self.engine = ExecutionEngine(ScopeGate(ScopeDefinition(domains=["app.test"])), _Registry(self.adapter),
                                      self.bus, ledger=self.audit, operator_input=self.broker)
        self.events = []
        for t in (E.CAPTURE_SILENT, E.OPERATOR_ANSWERED, E.OPERATOR_ABORTED, E.TASK_COMPLETED, E.TASK_FAILED):
            self.bus.subscribe(t, self.events.append)

    def task(self):
        return Task(capability="http_traffic_analysis", target="app.test", phase="vuln_analysis",
                    engagement_id="eng-1", options={})

    def answer_with(self, *answers):
        """Synchronous answers, like the CLI prompt."""
        queue = list(answers)

        def handler(event):
            choice, value = queue.pop(0)
            self.broker.answer(event.payload["question_id"], choice, value, actor="op")
        self.bus.subscribe(E.CAPTURE_SILENT, handler)

    def run_task(self, task=None):
        return asyncio.run(self.engine.execute_task(task or self.task()))

    def types(self, t):
        return [e for e in self.events if e.type == t]

    def test_import_har_answer_reruns_and_finds(self):
        self.write_har("t.har", har("https://app.test/"))
        self.answer_with((IMPORT_HAR, "t.har"))
        task = self.task()
        r = self.run_task(task)
        self.assertEqual(r.status, "success")
        self.assertTrue(r.findings)
        self.assertEqual(task.options["har_path"], str(self.dir / "t.har"))
        self.assertEqual(len(self.types(E.CAPTURE_SILENT)), 1)
        self.assertEqual(self.types(E.CAPTURE_SILENT)[0].payload["reason"], NOT_CONFIGURED)
        # each attempt is in the ledger; only the final one is coverage
        statuses = [x["status"] for x in self.audit.of("tool_operation")]
        self.assertEqual(statuses, ["awaiting_operator", "success"])
        self.assertEqual(len(self.engine.coverage("eng-1")), 1)

    def test_skip_is_recorded_not_silent(self):
        self.answer_with((SKIP, ""))
        r = self.run_task()
        self.assertEqual(r.status, "operator_skipped")
        self.assertIn("skipped by op", r.error)
        failed = self.types(E.TASK_FAILED)
        self.assertEqual(failed[-1].payload["status"], "operator_skipped")
        from redops.operator_view import classify
        self.assertEqual(classify("operator_skipped")[1], "skipped")

    def test_wait_asks_again_until_answered_otherwise(self):
        self.answer_with((WAIT, ""), (WAIT, ""), (SKIP, ""))
        r = self.run_task()
        self.assertEqual(r.status, "operator_skipped")
        self.assertEqual(len(self.types(E.CAPTURE_SILENT)), 3)
        self.assertEqual(len(self.audit.of("operator_answer")), 3)

    def test_har_with_no_target_traffic_asks_again(self):
        self.write_har("other.har", har("https://other.example/"))
        self.answer_with((IMPORT_HAR, "other.har"), (SKIP, ""))
        r = self.run_task()
        self.assertEqual(r.status, "operator_skipped")
        reasons = [e.payload["reason"] for e in self.types(E.CAPTURE_SILENT)]
        self.assertEqual(reasons, [NOT_CONFIGURED, NO_TRAFFIC_FOR_TARGET])

    def test_abort_aborts_the_engagement(self):
        self.answer_with((ABORT, ""))
        r = self.run_task()
        self.assertEqual(r.status, "cancelled")
        aborted = self.types(E.OPERATOR_ABORTED)
        self.assertEqual(len(aborted), 1)
        self.assertEqual(aborted[0].payload["actor"], "op")

    def test_waits_for_an_asynchronous_answer(self):
        # TUI: the handler returns at once, the operator answers later from another thread.
        def later(event):
            qid = event.payload["question_id"]
            threading.Timer(0.3, self.broker.answer, args=(qid, SKIP, "", "operator(tui)")).start()
        self.bus.subscribe(E.CAPTURE_SILENT, later)
        started = time.monotonic()
        r = self.run_task()
        self.assertGreaterEqual(time.monotonic() - started, 0.3)
        self.assertEqual(r.status, "operator_skipped")

    def test_no_answer_never_skips_on_its_own(self):
        async def go():
            t = asyncio.ensure_future(self.engine.execute_task(self.task()))
            await asyncio.sleep(0.5)
            self.assertFalse(t.done())          # still waiting for the operator
            self.assertEqual(len(self.broker.pending("eng-1")), 1)
            self.bus.publish(Event(type=E.OPERATOR_ABORTED, engagement_id="eng-1", publisher="x", payload={}))
            return await asyncio.wait_for(t, 5)
        r = asyncio.run(go())
        self.assertEqual(r.status, "cancelled")
        self.assertEqual(len(self.types(E.OPERATOR_ABORTED)), 1)   # no second abort from the engine

    def test_shutdown_while_waiting(self):
        async def go():
            t = asyncio.ensure_future(self.engine.execute_task(self.task()))
            await asyncio.sleep(0.3)
            await self.engine.shutdown()
            return await asyncio.wait_for(t, 5)
        self.assertEqual(asyncio.run(go()).status, "cancelled")

    def test_without_a_broker_it_is_reported_not_skipped(self):
        engine = ExecutionEngine(ScopeGate(ScopeDefinition(domains=["app.test"])), _Registry(self.adapter), self.bus)
        r = asyncio.run(engine.execute_task(self.task()))
        self.assertEqual(r.status, "operator_unavailable")
        self.assertIn("no capture is configured", r.error)

    def test_out_of_scope_target_never_reaches_the_adapter(self):
        self.answer_with((SKIP, ""))
        task = self.task()
        task.target = "evil.test"
        r = self.run_task(task)
        self.assertEqual(r.status, "scope_blocked")
        self.assertEqual(self.types(E.CAPTURE_SILENT), [])


# ── CyberAgent (LLM path) ───────────────────────────────────────────────────

class TestCyberAgentFixedObjective(unittest.TestCase):
    def agent(self, status, findings=()):
        from unittest.mock import AsyncMock, MagicMock
        from redops.core.cyber_agent import CyberAgent
        from redops.core.execution_engine import TaskResult
        engine = MagicMock()
        engine.execute_task = AsyncMock(return_value=TaskResult(task_id="t", status=status,
                                                                findings=list(findings)))
        planner = MagicMock()
        planner.permits.return_value = ""
        router = MagicMock()
        agent = CyberAgent(router, planner, engine, MagicMock(), MagicMock(), MagicMock())
        agent.is_available = lambda: True
        return agent, engine, router

    def objective(self):
        from unittest.mock import MagicMock
        return MagicMock(id="o1", description="traffic", capabilities=["http_traffic_analysis"], done_when="")

    def test_runs_the_analyzer_without_asking_the_llm(self):
        agent, engine, router = self.agent("success", findings=[object()])
        rep = asyncio.run(agent.run_objective(self.objective(), MagicMockEngagement(), "eng-1", "app.test", "domain"))
        self.assertEqual(rep.status, "completed")
        self.assertEqual(rep.tool_calls, ["http_traffic_analysis"])
        engine.execute_task.assert_awaited_once()
        router.route.assert_not_called()

    def test_operator_skip_is_a_skipped_objective_with_the_reason(self):
        agent, _, _ = self.agent("operator_skipped")
        rep = asyncio.run(agent.run_objective(self.objective(), MagicMockEngagement(), "eng-1", "app.test", "domain"))
        self.assertEqual(rep.status, "skipped")
        self.assertIn("operator_skipped", rep.summary)

    def test_other_outcomes_fail_the_objective(self):
        for status in ("capability_unavailable", "gate_blocked", "cancelled"):
            agent, _, _ = self.agent(status)
            rep = asyncio.run(agent.run_objective(self.objective(), MagicMockEngagement(), "eng-1", "app.test", "domain"))
            self.assertEqual(rep.status, "failed", status)

    def test_llm_cannot_choose_the_analyzer(self):
        from redops.core.cyber_agent import _TOOL_LIST
        from redops.core.task_contract import LLM_OPTION_KEYS
        self.assertNotIn("http_traffic_analysis", [t["tool"] for t in _TOOL_LIST])
        self.assertNotIn("http_traffic_analysis", LLM_OPTION_KEYS)


class MagicMockEngagement:
    target = "app.test"
    engagement_id = "eng-1"


# ── CLI, operator view, TUI bridge ──────────────────────────────────────────

class _Orch:
    def __init__(self, broker):
        self.operator_input = broker

    def answer_question(self, qid, choice, value="", actor="operator"):
        return self.operator_input.answer(qid, choice, value, actor)


class TestFrontEnds(_CaptureDir):
    def setUp(self):
        super().setUp()
        EventBus.reset()
        self.bus = EventBus.get_instance()
        self.broker = OperatorInputBroker(self.bus)
        self.orch = _Orch(self.broker)

    def ask(self):
        return self.broker.ask("eng-1", CaptureSilent(NOT_CONFIGURED, "no capture"),
                               task_id="t1", capability="http_traffic_analysis", target="app.test")

    def event(self, q):
        return Event(type=E.CAPTURE_SILENT, engagement_id="eng-1", publisher="x", payload=q.to_dict())

    def test_cli_prompt_choices(self):
        from redops import main
        self.write_har("t.har", har("https://app.test/"))
        for inputs, choice in ((["w"], WAIT), (["s"], SKIP), (["a"], ABORT), (["i", "t.har"], IMPORT_HAR),
                               (["x", "skip"], SKIP), (["i", "/etc/passwd", "s"], SKIP)):
            q = self.ask()
            with mock.patch("builtins.input", side_effect=inputs), mock.patch.object(main, "log_line"):
                main._question_handler(self.event(q), self.orch)
            self.assertEqual(q.answer.choice, choice, inputs)
            self.assertEqual(q.answer.actor, "operator(cli)")

    def test_cli_without_terminal_skips_under_a_named_actor(self):
        from redops import main
        q = self.ask()
        with mock.patch("builtins.input", side_effect=EOFError), mock.patch.object(main, "log_line"):
            main._question_handler(self.event(q), self.orch)
        self.assertEqual((q.answer.choice, q.answer.actor), (SKIP, main.NON_INTERACTIVE_ACTOR))

    def test_engagement_state_tracks_questions(self):
        from redops.operator_view import EngagementState, verdict
        st = EngagementState("eng-1")
        st.attach(self.bus)
        q = self.ask()
        snap = st.snapshot()
        self.assertEqual([x["question_id"] for x in snap["pending_questions"]], [q.id])
        self.assertTrue(any("AWAITING OPERATOR" in line for line in st.summary_lines()))
        self.broker.answer(q.id, SKIP, actor="op")
        snap = st.snapshot()
        self.assertEqual(snap["pending_questions"], [])
        self.assertEqual(snap["answers"][0]["choice"], SKIP)
        self.bus.publish(Event(type=E.TASK_FAILED, engagement_id="eng-1", publisher="x",
                               payload={"task_id": "t1", "capability": "http_traffic_analysis",
                                        "status": "operator_skipped"}))
        outcome, reasons = verdict({"status": "complete"}, st)
        self.assertEqual(outcome, "INCOMPLETE")
        self.assertIn("1 task(s) skipped by the operator", reasons)

    def test_engagement_state_ignores_question_answered_before_it_saw_it(self):
        # The CLI answers inside publish, so OPERATOR_ANSWERED can arrive first.
        from redops.operator_view import EngagementState
        st = EngagementState("eng-1")
        st.on_event(Event(type=E.OPERATOR_ANSWERED, engagement_id="eng-1", publisher="x",
                          payload={"question_id": "q-1", "choice": "skip"}))
        st.on_event(Event(type=E.CAPTURE_SILENT, engagement_id="eng-1", publisher="x",
                          payload={"question_id": "q-1"}))
        self.assertEqual(st.snapshot()["pending_questions"], [])

    def test_bridge_question_push_snapshot_and_answer(self):
        from redops.tui.bridge import ACTOR, Bridge, Run, describe_event
        pushes = []
        bridge = Bridge(pushes.append)
        run = Run("eng-1", "app.test", "scope.yaml", "web-surface", "")
        bridge.runs["eng-1"] = run
        q = self.ask()
        bridge._on_question(run, self.event(q), self.orch)
        self.assertEqual(pushes[-1]["push"], "question")
        self.assertEqual(pushes[-1]["data"]["question_id"], q.id)
        with mock.patch.object(bridge, "_findings", return_value=[]), \
                mock.patch.object(bridge, "_meta", return_value={}):
            snap = bridge.m_snapshot("eng-1")
        self.assertEqual([x["question_id"] for x in snap["questions"]], [q.id])
        res = bridge.handle({"id": 1, "method": "answer",
                             "params": {"engagement_id": "eng-1", "question_id": q.id, "choice": "bogus"}})
        self.assertIn("choose one of", res["error"])
        res = bridge.handle({"id": 2, "method": "answer",
                             "params": {"engagement_id": "eng-1", "question_id": q.id, "choice": "wait"}})
        self.assertEqual(res["result"]["choice"], WAIT)
        self.assertEqual(q.answer.actor, ACTOR)
        tag, level, text = describe_event(self.event(q))
        self.assertEqual((tag, level), ("ASK:PENDING", "gate"))
        self.assertIn("not_configured", text)

    def test_bridge_answer_without_a_live_run(self):
        from redops.tui.bridge import Bridge
        res = Bridge(lambda m: None).handle({"id": 1, "method": "answer", "params": {
            "engagement_id": "eng-x", "question_id": "q", "choice": "skip"}})
        self.assertIn("not running", res["error"])

    def test_runtime_without_a_handler_skips_under_a_named_actor(self):
        from redops import runtime
        q = self.ask()
        runtime._unattended_question(self.event(q), self.orch)
        self.assertEqual((q.answer.choice, q.answer.actor), (SKIP, runtime.UNATTENDED_ACTOR))


if __name__ == "__main__":
    unittest.main()
