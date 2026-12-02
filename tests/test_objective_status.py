"""Regression tests: an objective that dispatched no successful work must not be
reported as completed, and prerequisite-blocked capabilities must schedule their
missing prerequisites instead of silently failing."""
from __future__ import annotations

import asyncio
import unittest
from unittest.mock import MagicMock

import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.core.agent_loop import AgentLoop
from redops.core.cyber_agent import CyberAgent, ObjectiveReport
from redops.core.execution_engine import TaskResult
from redops.core.llm_router import RoutingDecision


def _cloud_decision() -> RoutingDecision:
    return RoutingDecision(
        route="CLOUD", provider="ollama", model="gpt-oss:20b-cloud", reason="test",
        estimated_cost_usd=0.0, fallback_strategy="USE_LOCAL", cache_eligible=False,
    )


def _agent(provider_texts, engine_results):
    """provider_texts: LLM replies in order (last one repeats once exhausted).
    engine_results: a fixed TaskResult, or a callable(task) -> TaskResult."""
    router = MagicMock()
    router.route.return_value = _cloud_decision()
    provider = MagicMock()
    replies = list(provider_texts)
    provider.complete.side_effect = lambda *a, **k: MagicMock(
        text=replies.pop(0) if len(replies) > 1 else replies[0]
    )
    router.get_provider.return_value = provider

    memory = MagicMock()
    memory.get_planning_context.return_value = MagicMock(text="ctx")
    memory.get_snapshot.return_value = MagicMock()
    memory.get_completed_capabilities.return_value = []

    planner = MagicMock()
    planner.make_task.side_effect = (
        lambda cap, engagement, target_type, **kw: MagicMock(capability=cap.id)
    )

    engine = MagicMock()
    if callable(engine_results):
        engine.execute_task.side_effect = lambda task: _coro(engine_results(task))
    else:
        engine.execute_task.side_effect = lambda task: _coro(engine_results)

    agent = CyberAgent(router, planner, engine, memory, MagicMock(), MagicMock())
    return agent, engine, memory


def _run(agent, desc="Port scan"):
    objective = MagicMock(id="obj-1", description=desc, done_when="ports known")
    return asyncio.run(
        agent.run_objective(objective, MagicMock(), "eng-1", "localhost", "domain", "goal")
    )


class TestObjectiveStatus(unittest.TestCase):

    def test_done_with_no_tool_run_is_failed_not_completed(self):
        # Mirrors obj-1 in the dvwa run: LLM says done immediately, no task dispatched.
        agent, engine, _ = _agent(['{"done": true, "summary": "already scanned"}'], None)
        report = _run(agent)
        self.assertEqual(report.status, "failed")
        self.assertIn("without any tool running", report.summary)
        engine.execute_task.assert_not_called()

    def test_done_after_only_failed_tools_is_failed(self):
        agent, _, _ = _agent(
            ['{"tool": "port_scan", "options": {}}', '{"done": true, "summary": "x"}'],
            TaskResult(task_id="t", status="tool_error", error="nmap missing"),
        )
        report = _run(agent)
        self.assertEqual(report.status, "failed")
        self.assertEqual(report.tool_calls, ["port_scan:tool_error"])

    def test_exhausted_iterations_with_only_failures_is_failed_with_reason(self):
        agent, _, _ = _agent(
            ['{"tool": "port_scan", "options": {}}'],
            TaskResult(task_id="t", status="tool_error", error="boom"),
        )
        report = _run(agent)
        self.assertEqual(report.status, "failed")
        self.assertIn("No successful tool runs", report.summary)

    def test_successful_tool_then_done_is_completed(self):
        agent, _, _ = _agent(
            ['{"tool": "port_scan", "options": {}}', '{"done": true, "summary": "ok"}'],
            TaskResult(task_id="t", status="success", findings=[]),
        )
        report = _run(agent)
        self.assertEqual(report.status, "completed")

    def test_prereq_blocked_runs_missing_prerequisite_then_retries(self):
        # dns_resolution requires subdomain_enum. First attempt is blocked, so
        # subdomain_enum must run, then dns_resolution is retried and succeeds.
        calls = []

        def engine_result(task):
            calls.append(task.capability)
            if task.capability == "dns_resolution" and calls.count("dns_resolution") == 1:
                return TaskResult(task_id="t", status="prereq_blocked", error="requires")
            return TaskResult(task_id="t", status="success", findings=[])

        agent, _, memory = _agent(
            ['{"tool": "dns_resolution", "options": {}}', '{"done": true, "summary": "ok"}'],
            engine_result,
        )
        report = _run(agent)
        self.assertEqual(calls, ["dns_resolution", "subdomain_enum", "dns_resolution"])
        self.assertEqual(report.status, "completed")
        recorded = [c.args[0] for c in memory.record_capability_run.call_args_list]
        self.assertIn("subdomain_enum", recorded)


class TestEngagementStatus(unittest.TestCase):

    def _loop(self, objectives, reports):
        orch = MagicMock()
        orch.get_active_objective.side_effect = list(objectives) + [None]
        orch.advance_objective.side_effect = [True] * (len(objectives) - 1) + [False]
        cyber = MagicMock()

        async def baseline(*args, **kwargs):
            return ""
        cyber.run_baseline_scan.side_effect = baseline

        async def run_objective(**kwargs):
            return reports.pop(0)
        cyber.run_objective.side_effect = run_objective
        memory = MagicMock()
        memory.get_findings.return_value = []
        loop = AgentLoop(MagicMock(), MagicMock(), memory, MagicMock(), MagicMock(), orchestrator=orch)
        loop.set_cyber_agent(cyber)
        return loop, orch

    def test_failed_objective_marks_engagement_failed(self):
        objs = [MagicMock(id="obj-1", description="a", gate=False, status="ACTIVE"),
                MagicMock(id="obj-2", description="b", gate=False, status="ACTIVE")]
        reports = [ObjectiveReport("obj-1", "failed", summary="no tools"),
                   ObjectiveReport("obj-2", "completed", summary="ok")]
        loop, orch = self._loop(objs, reports)
        result = asyncio.run(loop._run_with_cyber_agent(MagicMock(), "eng-1", "localhost", "domain", "", 0.0))
        self.assertEqual(result.status, "failed")
        self.assertEqual(len(result.failed_objectives), 1)
        self.assertEqual(result.failed_objectives[0], "a: no tools")  # the description, not the id
        self.assertEqual(orch.advance_objective.call_args_list[0].kwargs, {"status": "FAILED", "reason": "no tools"})
        self.assertEqual(orch.advance_objective.call_args_list[1].kwargs, {"status": "COMPLETE", "reason": ""})

    def test_all_objectives_completed_stays_complete(self):
        objs = [MagicMock(id="obj-1", description="a", gate=False, status="ACTIVE")]
        loop, _ = self._loop(objs, [ObjectiveReport("obj-1", "completed", summary="ok")])
        result = asyncio.run(loop._run_with_cyber_agent(MagicMock(), "eng-1", "localhost", "domain", "", 0.0))
        self.assertEqual(result.status, "complete")
        self.assertEqual(result.failed_objectives, [])


async def _coro_impl(value):
    return value


def _coro(value):
    return _coro_impl(value)


if __name__ == "__main__":
    unittest.main()
