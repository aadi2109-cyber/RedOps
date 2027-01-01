"""Ticket 09: one validated task contract for planner and CyberAgent proposals."""
from __future__ import annotations

import asyncio
import json
import sys, pathlib
import types
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.core import cyber_agent as cyber_agent_mod
from redops.core.agent_loop import AgentLoop
from redops.core.capability_registry import get_capability
from redops.core.cyber_agent import CyberAgent
from redops.core.event_bus import EventBus
from redops.core.events import SCOPE_REJECTED, TASK_FAILED
from redops.core.execution_engine import ExecutionEngine, TaskResult
from redops.core.llm_router import RoutingDecision
from redops.core.memory_manager import MemoryManager
from redops.core.planner import ExecutionPlan, Planner, PlannerInput, Task
from redops.core.plugin_registry import PluginRegistry
from redops.core.policy import GateKeeper
from redops.core.scope_gate import ScopeDefinition, ScopeGate
from redops.core.task_contract import (
    LoopGuard, TaskContractError, validate_llm_options, validate_task,
)


class _Runbook:
    opsec_level = "NORMAL"


def _task(**kw):
    base = dict(capability="port_scan", target="example.com", phase="scanning",
                engagement_id="eng-1", options={"engagement_id": "eng-1"})
    base.update(kw)
    return Task(**base)


class TestLlmOptionAllowlist(unittest.TestCase):
    def test_allowed_options_pass_unchanged(self):
        opts = {"ports": "80,443", "timing": "T2", "scripts": "http-title"}
        self.assertEqual(validate_llm_options("port_scan", opts), opts)

    def test_none_and_empty_are_empty(self):
        self.assertEqual(validate_llm_options("port_scan", None), {})
        self.assertEqual(validate_llm_options("port_scan", {}), {})

    def test_non_object_rejected(self):
        for bad in ([], "x", 3):
            with self.assertRaises(TaskContractError):
                validate_llm_options("port_scan", bad)

    def test_unknown_key_rejected(self):
        with self.assertRaises(TaskContractError) as cm:
            validate_llm_options("port_scan", {"ports": "80", "extra": 1})
        self.assertFalse(cm.exception.authority)

    def test_option_valid_for_another_capability_rejected(self):
        with self.assertRaises(TaskContractError):
            validate_llm_options("port_scan", {"wordlist": "builtin"})

    def test_authority_keys_flagged(self):
        for key in ("engagement_id", "scope", "in_scope", "target", "approved", "approval",
                    "gate_approved", "policy", "opsec_level", "provider", "privacy_required",
                    "timeout", "max_tool_calls", "allow_out_of_scope", "bypass_policy"):
            with self.assertRaises(TaskContractError, msg=key) as cm:
                validate_llm_options("port_scan", {key: "x"})
            self.assertTrue(cm.exception.authority, key)

    def test_wrong_value_shapes_rejected(self):
        for cap, opts in [
            ("port_scan", {"ports": {"a": 1}}),
            ("port_scan", {"scripts": 5}),
            ("exploitation", {"level": "high"}),
            ("exploitation", {"level": True}),
            ("web_param_discovery", {"urls": "http://x"}),
            ("web_vuln_scan", {"targets": [{"url": "http://x", "scope": "all"}]}),
            ("cve_correlation", {"services": ["apache"]}),
        ]:
            with self.assertRaises(TaskContractError, msg=str(opts)):
                validate_llm_options(cap, opts)

    def test_capability_without_llm_options_takes_none(self):
        self.assertEqual(validate_llm_options("subdomain_enum", {}), {})
        with self.assertRaises(TaskContractError):
            validate_llm_options("subdomain_enum", {"ports": "80"})

    def test_every_allowed_option_key_has_a_registered_value_check(self):
        # Regression: a key added to LLM_OPTION_KEYS without a matching entry in
        # _VALUE_CHECKS used to raise a raw KeyError instead of a clean
        # TaskContractError (found while adding "cookie" for exploitation).
        from redops.core.task_contract import LLM_OPTION_KEYS

        for cap_id, keys in LLM_OPTION_KEYS.items():
            for key in keys:
                try:
                    validate_llm_options(cap_id, {key: object()})
                except TaskContractError as exc:
                    self.assertNotIn("no value check registered", str(exc), (cap_id, key))

    def test_exploitation_cookie_option(self):
        opts = {"path": "/vulnerabilities/sqli/", "cookie": "PHPSESSID=abc; security=low"}
        self.assertEqual(validate_llm_options("exploitation", opts), opts)
        with self.assertRaises(TaskContractError):
            validate_llm_options("exploitation", {"cookie": 123})


class TestValidateTask(unittest.TestCase):
    def test_valid_task_passes(self):
        validate_task(_task())

    def test_rejections(self):
        cases = [
            _task(capability="made_up"),
            _task(phase="exploitation"),
            _task(target=""),
            _task(target=None),
            _task(options="nope"),
            _task(options={"scope": "all"}),
            _task(options={"engagement_id": "someone-else"}),
            _task(options={"approved": True}),
        ]
        for t in cases:
            with self.assertRaises(TaskContractError, msg=repr(t)):
                validate_task(t)

    def test_authority_flag_on_option_keys(self):
        with self.assertRaises(TaskContractError) as cm:
            validate_task(_task(options={"scope": "all"}))
        self.assertTrue(cm.exception.authority)


class TestEngineRejectsInvalidTasks(unittest.TestCase):
    def setUp(self):
        EventBus.reset()
        self.bus = EventBus.get_instance()
        self.scope = ScopeGate(ScopeDefinition(domains=["example.com"]), enforce_ports=True)
        self.engine = ExecutionEngine(
            self.scope, PluginRegistry(), self.bus, runbook=_Runbook(),
            memory_manager=MemoryManager(db_path=":memory:"), gatekeeper=GateKeeper(self.bus),
        )

    def test_invalid_task_never_reaches_policy_or_adapter(self):
        failed, rejected = [], []
        self.bus.subscribe(TASK_FAILED, failed.append)
        self.bus.subscribe(SCOPE_REJECTED, rejected.append)
        before = (set(self.scope.scope.domains), list(getattr(self.scope.scope, "ports", []) or []))
        r = asyncio.run(self.engine.execute_task(
            _task(options={"engagement_id": "eng-1", "scope": ["evil.test"], "approved": True})))
        self.assertEqual(r.status, "invalid_task")
        self.assertEqual(len(failed), 1)
        self.assertTrue(failed[0].payload["authority_attempt"])
        self.assertEqual(rejected, [])
        after = (set(self.scope.scope.domains), list(getattr(self.scope.scope, "ports", []) or []))
        self.assertEqual(before, after)

    def test_unknown_capability_is_invalid_not_a_crash(self):
        r = asyncio.run(self.engine.execute_task(_task(capability="nope")))
        self.assertEqual(r.status, "invalid_task")


class TestPlannerCyberAgentParity(unittest.TestCase):
    def setUp(self):
        EventBus.reset()
        self.bus = EventBus.get_instance()
        self.memory = MemoryManager(db_path=":memory:")
        self.memory.record_capability_run("web_param_discovery", "eng-1", status="success")
        self.planner = Planner(PluginRegistry(), self.memory)
        self.engagement = types.SimpleNamespace(target="example.com", id="eng-1", goal_description="")
        self.engine = ExecutionEngine(
            ScopeGate(ScopeDefinition(domains=["example.com"]), enforce_ports=True),
            PluginRegistry(), self.bus, runbook=_Runbook(),
            memory_manager=self.memory, gatekeeper=GateKeeper(self.bus),
        )

    def _both(self, cap_id, llm_options):
        cap = get_capability(cap_id)
        agent_path = self.planner.make_task(
            cap, self.engagement, "domain", engagement_id="eng-1", llm_options=dict(llm_options))
        graph_path = self.planner._make_task(
            cap, PlannerInput(engagement=self.engagement, target_type="domain", objective=None,
                              memory=None, operator_notes=[], engagement_id="eng-1"),
            dict(llm_options))
        return agent_path, graph_path

    def test_same_schema_same_fields(self):
        a, g = self._both("exploitation", {"port": 80, "path": "/"})
        for f in ("capability", "target", "target_type", "phase", "options", "engagement_id"):
            self.assertEqual(getattr(a, f), getattr(g, f), f)
        self.assertEqual(a.options["engagement_id"], "eng-1")
        self.assertEqual(type(a), type(g))

    def test_engagement_id_always_present_on_planner_tasks(self):
        a, g = self._both("port_scan", {})
        self.assertEqual(g.options["engagement_id"], "eng-1")

    def test_both_paths_reject_the_same_bad_proposal(self):
        for bad in ({"scope": "all"}, {"engagement_id": "other"}, {"bogus": 1}):
            with self.assertRaises(TaskContractError):
                self._both("port_scan", bad)

    def test_graph_path_drops_invalid_suggestion_instead_of_running_it(self):
        cap = get_capability("port_scan")
        self.assertEqual(Planner._vet_llm_options(cap, {"ports": "80", "scope": "all"}), {})
        self.assertEqual(Planner._vet_llm_options(cap, {"ports": "80"}), {"ports": "80"})

    def test_llm_cannot_override_trusted_engagement_id(self):
        with self.assertRaises(TaskContractError):
            self.planner.make_task(get_capability("port_scan"), self.engagement, "domain",
                                   engagement_id="eng-1", llm_options={"engagement_id": "x"})

    def test_policy_decisions_identical(self):
        a, g = self._both("exploitation", {"port": 80, "path": "/"})
        ra = asyncio.run(self.engine.execute_task(a))
        rg = asyncio.run(self.engine.execute_task(g))
        self.assertEqual(ra.status, rg.status)
        self.assertEqual(ra.status, "gate_blocked")
        a2, g2 = self._both("port_scan", {"ports": "9999"})
        self.assertEqual(asyncio.run(self.engine.execute_task(a2)).status,
                         asyncio.run(self.engine.execute_task(g2)).status)


class TestLoopGuard(unittest.TestCase):
    def test_duplicate_refused(self):
        g = LoopGuard()
        self.assertIsNone(g.admit("port_scan", "t", {"ports": "80"}))
        self.assertIn("duplicate", g.admit("port_scan", "t", {"ports": "80"}))
        self.assertIsNone(g.admit("port_scan", "t", {"ports": "81"}))
        self.assertIsNone(g.admit("port_scan", "t", {"ports": "80", "scripts": "x"}))

    def test_option_order_does_not_hide_duplicates(self):
        g = LoopGuard()
        g.admit("port_scan", "t", {"a": 1, "b": 2})
        self.assertIn("duplicate", g.admit("port_scan", "t", {"b": 2, "a": 1}))

    def test_tool_call_ceiling(self):
        g = LoopGuard(max_tool_calls=2)
        self.assertIsNone(g.admit("c", "t", {"n": 1}))
        self.assertIsNone(g.admit("c", "t", {"n": 2}))
        self.assertIn("ceiling", g.admit("c", "t", {"n": 3}))
        self.assertIn("ceiling", g.stop_reason)

    def test_iteration_ceiling(self):
        g = LoopGuard(max_iterations=2)
        self.assertIsNone(g.start_iteration())
        self.assertIsNone(g.start_iteration())
        self.assertIn("iteration", g.start_iteration())

    def test_forget_allows_retry(self):
        g = LoopGuard(max_tool_calls=1)
        g.admit("c", "t", {})
        g.forget("c", "t", {})
        self.assertIsNone(g.admit("c", "t", {}))


def _cloud():
    return RoutingDecision(route="CLOUD", provider="ollama", model="m", reason="t",
                           estimated_cost_usd=0.0, fallback_strategy="USE_LOCAL", cache_eligible=False)


def _agent(replies, statuses=None):
    router = MagicMock()
    router.route.return_value = _cloud()
    provider = MagicMock()
    provider.complete.side_effect = [MagicMock(text=r) for r in replies]
    router.get_provider.return_value = provider
    memory = MagicMock()
    memory.get_planning_context.return_value = MagicMock(text="ctx")
    memory.get_completed_capabilities.return_value = []
    planner = MagicMock()
    planner.make_task.side_effect = lambda cap, *a, **k: Task(
        capability=cap.id, target="example.com", phase=cap.phase, engagement_id="eng-1",
        options=dict(k.get("llm_options") or {}))
    engine = MagicMock()
    calls = []

    async def run(task):
        calls.append(task)
        return TaskResult(task_id=task.id, status=(statuses or ["success"])[0])
    engine.execute_task = run
    return CyberAgent(router, planner, engine, memory, MagicMock(), MagicMock()), calls, planner


def _choice(tool, **options):
    return json.dumps({"tool": tool, "category": "scanner", "options": options})


def _run(agent):
    objective = MagicMock(id="o", description="d", done_when="x")
    engagement = types.SimpleNamespace(target="example.com")
    return asyncio.run(agent.run_objective(objective, engagement, "eng-1", "example.com", "domain", "g"))


class TestCyberAgentGuardrails(unittest.TestCase):
    def test_authority_options_rejected_and_never_executed(self):
        bad = _choice("port_scan", scope=["evil.test"], approved=True, engagement_id="other")
        agent, calls, planner = _agent([bad, bad, bad])
        report = _run(agent)
        self.assertEqual(calls, [])
        planner.make_task.assert_not_called()
        self.assertEqual(report.status, "failed")
        self.assertEqual(report.tool_calls, ["port_scan:rejected"] * 3)

    def test_extra_field_rejected_valid_proposal_then_runs(self):
        agent, calls, _ = _agent([
            _choice("port_scan", ports="80", sneaky="1"),
            _choice("port_scan", ports="80"),
            '{"done": true, "summary": "ok"}',
        ])
        report = _run(agent)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0].options["ports"], "80")
        self.assertEqual(report.status, "completed")

    def test_duplicate_proposal_does_not_rerun(self):
        same = _choice("port_scan", ports="80")
        agent, calls, _ = _agent([same, same, same, same])
        report = _run(agent)
        self.assertEqual(len(calls), 1)
        self.assertEqual(report.tool_calls, ["port_scan:success"])

    def test_gate_blocked_capability_not_retried_forever(self):
        same = _choice("exploitation", port=80)
        agent, calls, _ = _agent([same] * 10, statuses=["gate_blocked"])
        _run(agent)
        self.assertEqual(len(calls), 1)

    def test_tool_call_ceiling_stops_runaway(self):
        replies = [_choice("port_scan", ports=str(80 + i)) for i in range(10)]
        agent, calls, _ = _agent(replies)
        with patch.object(cyber_agent_mod, "_MAX_TOOL_CALLS", 3):
            report = _run(agent)
        self.assertEqual(len(calls), 3)
        self.assertIn("ceiling", report.summary)


class TestAgentLoopGuard(unittest.TestCase):
    def test_repeated_identical_plan_excludes_capability_instead_of_stopping(self):
        """A capability offered twice with identical options (the planner has nothing
        else to say about it) is excluded from later plans rather than ending the whole
        engagement — see PlannerInput.blocked_capabilities. A realistic planner stops
        proposing it once excluded, so the run settles (no more tasks) instead of
        hitting the iteration ceiling."""
        EventBus.reset()
        task = _task(options={"engagement_id": "eng-1", "ports": "80"})
        plans = []

        class _Planner:
            def plan(self, _input):
                plans.append(1)
                if "port_scan" in _input.blocked_capabilities:
                    return ExecutionPlan(tasks=[])
                return ExecutionPlan(tasks=[_task(options=dict(task.options))])

        executed = []
        engine = MagicMock()

        async def run(t):
            executed.append(t)
            return TaskResult(task_id=t.id, status="gate_blocked")
        engine.execute_task = run
        memory = MagicMock()
        loop = AgentLoop(_Planner(), engine, memory, EventBus.get_instance(),
                         types.SimpleNamespace(planner=types.SimpleNamespace(
                             max_loop_iterations=50, max_tool_calls=100)))
        engagement = types.SimpleNamespace(target="example.com", id="eng-1", goal_description="")
        asyncio.run(loop.run(engagement))
        self.assertEqual(len(executed), 1)
        self.assertEqual(len(plans), 3)  # offered, offered again (duplicate, excluded), then empty
        self.assertEqual(loop.stop_reason, "")  # graceful settle, not a ceiling stop

    def test_repeated_identical_plan_hits_ceiling_if_planner_never_excludes_it(self):
        """If the planner keeps offering the identical task regardless of exclusion
        (never seen in practice, but guarded against), the run still terminates —
        bounded by the iteration ceiling — instead of looping forever."""
        EventBus.reset()
        task = _task(options={"engagement_id": "eng-1", "ports": "80"})
        plans = []

        class _Planner:
            def plan(self, _input):
                plans.append(1)
                return ExecutionPlan(tasks=[_task(options=dict(task.options))])

        executed = []
        engine = MagicMock()

        async def run(t):
            executed.append(t)
            return TaskResult(task_id=t.id, status="gate_blocked")
        engine.execute_task = run
        memory = MagicMock()
        loop = AgentLoop(_Planner(), engine, memory, EventBus.get_instance(),
                         types.SimpleNamespace(planner=types.SimpleNamespace(
                             max_loop_iterations=5, max_tool_calls=100)))
        engagement = types.SimpleNamespace(target="example.com", id="eng-1", goal_description="")
        asyncio.run(loop.run(engagement))
        self.assertEqual(len(executed), 1)
        self.assertLessEqual(len(plans), 6)  # bounded by the iteration ceiling, never unbounded

    def test_tool_call_ceiling(self):
        EventBus.reset()
        n = [0]

        class _Planner:
            def plan(self, _input):
                n[0] += 1
                return ExecutionPlan(tasks=[_task(options={"engagement_id": "eng-1", "ports": str(n[0])})])

        executed = []
        engine = MagicMock()

        async def run(t):
            executed.append(t)
            return TaskResult(task_id=t.id, status="success")
        engine.execute_task = run
        loop = AgentLoop(_Planner(), engine, MagicMock(), EventBus.get_instance(),
                         types.SimpleNamespace(planner=types.SimpleNamespace(
                             max_loop_iterations=50, max_tool_calls=4)))
        asyncio.run(loop.run(types.SimpleNamespace(target="example.com", id="eng-1", goal_description="")))
        self.assertEqual(len(executed), 4)
        self.assertIn("ceiling", loop.stop_reason)


if __name__ == "__main__":
    unittest.main()
