"""CyberAgent honors the operator's own adapter pins and seed cookie (New Engagement form),
set via engagement_overrides.py. The operator's pin wins over a conflicting model "use"; the
seed cookie only fills the gap when the model's own proposal has none."""
from __future__ import annotations

import unittest
from unittest.mock import MagicMock

from redops.core import engagement_overrides as O
from redops.core.execution_engine import TaskResult
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from tests.test_agent_feedback import _run, _scripted
from tests.test_cyber_agent import _coro, _make_agent


def _meta(tool_id, capability, priority=100, risk="LOW", installed=True):
    return ToolMetadata(tool_id=tool_id, binary_name=tool_id, binary_version="", capabilities=[capability],
                        supported_phases=["recon"], input_types=["ip"], output_schema="x", requirements=[],
                        estimated_runtime_s=1, risk_level=risk, required_privileges="none", installed=installed,
                        priority=priority)


def _registry():
    reg = PluginRegistry()
    reg.register("port_scan", object, _meta("rustscan", "port_scan", priority=10))
    reg.register("port_scan", object, _meta("naabu", "port_scan", priority=50))
    return reg


def _exploitation_registry():
    reg = PluginRegistry()
    reg.register("exploitation", object, _meta("sqlmap", "exploitation"))
    reg.register("credential_exploitation", object, _meta("credential_check", "credential_exploitation"))
    return reg


def _agent_with(registry, replies):
    router, provider = _scripted(replies)
    agent, engine, _ = _make_agent(router)
    agent._planner._registry = registry
    agent._planner._runbook = MagicMock(opsec_level="NORMAL")
    agent._planner.make_task.side_effect = lambda *a, **k: MagicMock(tool_id=None)
    tasks = []

    def execute(task):
        tasks.append(task)
        return _coro(TaskResult(task_id="t", status="success"))
    engine.execute_task = MagicMock(side_effect=execute)
    events = []
    agent._audit_emit = lambda event, **kw: events.append((event, kw))  # type: ignore[method-assign]
    return agent, provider, tasks, events


class TestOperatorToolPin(unittest.TestCase):
    def tearDown(self):
        O.clear_all("e1")

    def test_operator_pin_overrides_the_models_own_use(self):
        O.set_tool_pins("e1", {"port_scan": "naabu"})
        reg = _registry()
        agent, _, tasks, events = _agent_with(reg, [
            '{"tool": "port_scan", "use": "rustscan", "options": {}}', '{"done": true, "summary": "s"}'])
        _run(agent)
        self.assertTrue(tasks)
        self.assertEqual(tasks[0].tool_id, "naabu")
        self.assertEqual(events, [("tool_pinned", {"engagement_id": "e1", "capability": "port_scan",
                                                    "tool": "naabu", "default": "rustscan",
                                                    "pinned_by": "operator"})])

    def test_operator_pin_applies_even_without_a_model_use(self):
        O.set_tool_pins("e1", {"port_scan": "naabu"})
        reg = _registry()
        agent, _, tasks, events = _agent_with(reg, [
            '{"tool": "port_scan", "options": {}}', '{"done": true, "summary": "s"}'])
        _run(agent)
        self.assertEqual(tasks[0].tool_id, "naabu")
        self.assertEqual(events[0][1]["pinned_by"], "operator")

    def test_an_uninstalled_operator_pin_falls_back_to_the_models_choice(self):
        O.set_tool_pins("e1", {"port_scan": "gone-tool"})
        reg = _registry()
        agent, _, tasks, events = _agent_with(reg, [
            '{"tool": "port_scan", "use": "naabu", "options": {}}', '{"done": true, "summary": "s"}'])
        _run(agent)
        self.assertEqual(tasks[0].tool_id, "naabu")
        self.assertEqual(events, [("tool_pinned", {"engagement_id": "e1", "capability": "port_scan",
                                                    "tool": "naabu", "default": "rustscan",
                                                    "pinned_by": "model"})])

    def test_no_pin_set_is_unaffected(self):
        reg = _registry()
        agent, _, tasks, events = _agent_with(reg, [
            '{"tool": "port_scan", "options": {}}', '{"done": true, "summary": "s"}'])
        _run(agent)
        self.assertIsNone(tasks[0].tool_id)
        self.assertEqual(events, [])

    def test_a_pin_for_another_engagement_does_not_leak_in(self):
        O.set_tool_pins("some-other-engagement", {"port_scan": "naabu"})
        self.addCleanup(O.clear_all, "some-other-engagement")
        reg = _registry()
        agent, _, tasks, events = _agent_with(reg, [
            '{"tool": "port_scan", "options": {}}', '{"done": true, "summary": "s"}'])
        _run(agent)
        self.assertIsNone(tasks[0].tool_id)
        self.assertEqual(events, [])


class TestSeedCookie(unittest.TestCase):
    def tearDown(self):
        O.clear_all("e1")

    def _agent(self, replies):
        router, provider = _scripted(replies)
        agent, engine, _ = _make_agent(router)
        agent._planner._registry = _exploitation_registry()
        agent._planner._runbook = MagicMock(opsec_level="NORMAL")
        seen_options = []

        def make_task(*a, **k):
            seen_options.append(dict(k.get("llm_options") or {}))
            return MagicMock(tool_id=None)
        agent._planner.make_task.side_effect = make_task
        engine.execute_task = MagicMock(
            side_effect=lambda task: _coro(TaskResult(task_id="t", status="success")))
        return agent, provider, seen_options

    def test_seed_cookie_fills_exploitation_when_the_model_supplies_none(self):
        O.set_seed_cookie("e1", "PHPSESSID=abc123")
        agent, _, seen = self._agent([
            '{"tool": "exploitation", "options": {"path": "/a.php"}}', '{"done": true, "summary": "s"}'])
        _run(agent)
        self.assertEqual(seen[0].get("cookie"), "PHPSESSID=abc123")

    def test_the_models_own_cookie_is_never_overridden(self):
        O.set_seed_cookie("e1", "PHPSESSID=abc123")
        agent, _, seen = self._agent([
            '{"tool": "exploitation", "options": {"path": "/a.php", "cookie": "SID=model-found"}}',
            '{"done": true, "summary": "s"}'])
        _run(agent)
        self.assertEqual(seen[0].get("cookie"), "SID=model-found")

    def test_other_capabilities_are_not_seeded(self):
        O.set_seed_cookie("e1", "PHPSESSID=abc123")
        agent, _, seen = self._agent([
            '{"tool": "credential_exploitation", "options": {"path": "/login"}}', '{"done": true, "summary": "s"}'])
        _run(agent)
        self.assertNotIn("cookie", seen[0])

    def test_no_seed_set_is_unaffected(self):
        agent, _, seen = self._agent([
            '{"tool": "exploitation", "options": {"path": "/a.php"}}', '{"done": true, "summary": "s"}'])
        _run(agent)
        self.assertNotIn("cookie", seen[0])


if __name__ == "__main__":
    unittest.main()
