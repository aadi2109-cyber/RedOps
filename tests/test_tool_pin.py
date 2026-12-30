"""The model may name the tool for a capability with "use": it is listed, checked by the harness, audited and
sent to the engine as a pin."""
from __future__ import annotations

import asyncio
from unittest.mock import MagicMock

import pytest

from redops.core.execution_engine import TaskResult
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from tests.test_agent_feedback import _run, _scripted
from tests.test_cyber_agent import _coro, _make_agent


def meta(tool_id, priority=100, risk="LOW", installed=True):
    return ToolMetadata(tool_id=tool_id, binary_name=tool_id, binary_version="", capabilities=["port_scan"],
                        supported_phases=["recon"], input_types=["ip"], output_schema="x", requirements=[],
                        estimated_runtime_s=1, risk_level=risk, required_privileges="none", installed=installed,
                        priority=priority)


@pytest.fixture()
def registry():
    reg = PluginRegistry()
    reg.register("port_scan", object, meta("rustscan", priority=10))
    reg.register("port_scan", object, meta("nmapx", priority=50, risk="HIGH"))
    reg.register("port_scan", object, meta("gone", priority=1, installed=False))
    return reg


def test_tools_for_lists_installed_tools_best_first_and_respects_silent_opsec(registry):
    assert [m.tool_id for m in registry.tools_for("port_scan")] == ["rustscan", "nmapx"]
    silent = MagicMock(level="SILENT")
    assert [m.tool_id for m in registry.tools_for("port_scan", silent)] == ["rustscan"]
    assert registry.tools_for("nope") == []


def agent_with(registry, replies, engine_result=None):
    router, provider = _scripted(replies)
    agent, engine, _ = _make_agent(router)
    agent._planner._registry = registry
    agent._planner._runbook = MagicMock(opsec_level="NORMAL")
    agent._planner.make_task.side_effect = lambda *a, **k: MagicMock(tool_id=None)   # a task nobody has pinned
    tasks = []

    def execute(task):
        tasks.append(task)
        return _coro(engine_result or TaskResult(task_id="t", status="success"))
    engine.execute_task = MagicMock(side_effect=execute)
    events = []
    agent._audit_emit = lambda event, **kw: events.append((event, kw))     # type: ignore[method-assign]
    return agent, provider, tasks, events


def test_the_prompt_lists_the_choices_only_when_there_are_several(registry):
    agent, _, _, _ = agent_with(registry, [])
    text, _, _ = agent._render_tools("ip")
    assert "tools: rustscan (default), nmapx" in text
    assert text.count("tools: ") == 1                      # the other capabilities have nothing to choose
    assert '"use"' in __import__("redops.core.cyber_agent", fromlist=["_RULES"])._RULES


def test_a_valid_use_is_sent_to_the_engine_as_a_pin_and_audited(registry):
    agent, provider, tasks, events = agent_with(registry, [
        '{"tool": "port_scan", "use": "nmapx", "options": {}}', '{"done": true, "summary": "s"}'])
    _run(agent)
    assert tasks and tasks[0].tool_id == "nmapx"
    assert events == [("tool_pinned", {"engagement_id": "e1", "capability": "port_scan", "tool": "nmapx",
                                       "default": "rustscan", "pinned_by": "model"})]


def test_without_use_nothing_is_pinned_and_nothing_is_audited(registry):
    agent, _, tasks, events = agent_with(registry, [
        '{"tool": "port_scan", "options": {}}', '{"done": true, "summary": "s"}'])
    _run(agent)
    assert tasks and tasks[0].tool_id is None and events == []


@pytest.mark.parametrize("use", ["gone", "ghost", "../../bin/sh", "httpx"])
def test_an_uninstalled_unknown_or_wrong_tool_is_refused_with_the_valid_ones(registry, use):
    agent, provider, tasks, events = agent_with(registry, [
        f'{{"tool": "port_scan", "use": "{use}", "options": {{}}}}', '{"done": true, "summary": "s"}'])
    _run(agent)
    assert tasks == [] and events == []                    # it never reached the engine
    second = provider.complete.call_args_list[1].args[0]
    assert "is not an installed tool that can run it here" in second
    assert "Tools for port_scan: rustscan, nmapx" in second


def test_a_tool_that_the_opsec_level_excludes_cannot_be_pinned(registry):
    agent, provider, tasks, _ = agent_with(registry, [
        '{"tool": "port_scan", "use": "nmapx", "options": {}}', '{"done": true, "summary": "s"}'])
    agent._planner._runbook = MagicMock(opsec_level="SILENT")
    _run(agent)
    assert tasks == []
    assert "Tools for port_scan: rustscan." in provider.complete.call_args_list[1].args[0]


def test_use_must_be_a_string_and_only_goes_with_a_tool():
    agent, _, _ = _make_agent(MagicMock())
    assert agent._parse_choice_checked('{"tool": "port_scan", "use": "x"}')[0]["use"] == "x"
    assert agent._parse_choice_checked('{"tool": "port_scan", "use": null}')[0] is not None
    for bad in ('{"tool": "port_scan", "use": 3}', '{"tool": "port_scan", "use": ""}',
                '{"workflow": "w", "use": "x"}', '{"propose_workflow": "id: x", "use": "x"}'):
        assert agent._parse_choice_checked(bad)[0] is None, bad


def test_the_pin_survives_a_prerequisite_retry(registry):
    agent, _, tasks, _ = agent_with(registry, [
        '{"tool": "port_scan", "use": "rustscan", "options": {}}', '{"done": true, "summary": "s"}'])
    results = [TaskResult(task_id="a", status="prereq_blocked"), TaskResult(task_id="b", status="success")]
    calls = []

    async def fake_execute(cap, options, *args, guard=None, tool_id=None):
        calls.append(tool_id)
        return results[len(calls) - 1]

    async def prereqs(*a, **k):
        return True
    agent._execute_capability = fake_execute       # type: ignore[method-assign]
    agent._ensure_prereqs = prereqs                # type: ignore[method-assign]
    _run(agent)
    assert calls == ["rustscan", "rustscan"]
