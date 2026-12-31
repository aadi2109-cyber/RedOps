"""Step 9b of the extensibility plan: a workflow ``agent:`` step runs one narrow job for the model.

It gets a literal objective, a few capabilities, its own knowledge packs and lower ceilings; everything else (scope,
gates, validation, audit) is the ordinary objective loop. It cannot start workflows, and it is skipped, with the
reason recorded, when there is no model.
"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace as NS
from unittest.mock import MagicMock

import pytest

from redops.core.cyber_agent import ObjectiveReport
from redops.core.execution_engine import TaskResult
from redops.workflows.findings import ListFindings
from redops.workflows.loader import WorkflowError, load_text
from redops.workflows.model import Agent, walk
from redops.workflows.describe import describe
from redops.workflows.runner import WorkflowRunner
from tests.test_agent_feedback import _scripted
from tests.test_cyber_agent import _coro, _make_agent
from tests.test_knowledge import make_pack
from tests.test_workflows import FakeExecutor, wrap

AGENT = """
- id: sqli
  agent: Find and confirm error-based SQL injection in the login form
  done_when: one injection is confirmed or the parameters are exhausted
  capabilities: [web_param_discovery, web_vuln_scan]
  max_iterations: 5
  max_tool_calls: 8
"""


@pytest.fixture()
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("REDOPS_KNOWLEDGE_DIR", str(tmp_path / "know"))
    monkeypatch.delenv("REDOPS_KNOWLEDGE_PACKS", raising=False)
    (tmp_path / "know").mkdir()
    return tmp_path / "know"


# ── loading ────────────────────────────────────────────────────────────────

def test_an_agent_step_loads_and_counts_its_tool_calls_toward_the_maximum_runs():
    wf = load_text(wrap(AGENT + "  then:\n    - capability: cve_correlation\n"), check_tools=False)
    node = next(n for n in walk(wf.steps) if isinstance(n, Agent))
    assert node.capabilities == ["web_param_discovery", "web_vuln_scan"] and node.max_tool_calls == 8
    assert wf.max_runs == 8 + 1


def test_an_agent_inside_a_loop_is_multiplied_by_the_loop_ceiling():
    text = wrap("- foreach: \"findings(type='web_host')\"\n  as: h\n  max_items: 10\n  do:\n"
                + "\n".join("    " + line for line in AGENT.strip().splitlines()))
    assert load_text(text, check_tools=False).max_runs == 10 * 8


@pytest.mark.parametrize("change, message", [
    ("  max_tool_calls: 8", "max_tool_calls is required"),
    ("  max_iterations: 5", "max_iterations is required"),
    ("  capabilities: []", "capabilities is required"),
    ("  capabilities: [subdomain_enum]", "cannot be given to an agent"),
    ("  capabilities: [port_scan, port_scan]", "twice"),
    ("  capabilities: [a, b, c, d, e, f, g]", "capabilities is required"),
    ("  max_iterations: 11", "limit is 10"),
    ("  max_tool_calls: 21", "limit is 20"),
    ("  max_tool_calls: 0", "max_tool_calls is required"),
    ("  tool: httpx", "unknown keys"),
    ("  with: {x: 1}", "unknown keys"),
    ("  knowledge: [ghost, a, b, c]", "at most 3"),
    ("  knowledge: ['../x']", "pack names"),
])
def test_an_agent_step_must_declare_ceilings_and_a_short_capability_list(change, message):
    lines = {"max_tool_calls": "  max_tool_calls: 8", "max_iterations": "  max_iterations: 5",
             "capabilities": "  capabilities: [web_param_discovery, web_vuln_scan]"}
    body = AGENT
    key = change.split(":")[0].strip()
    if key in lines and message.endswith("is required") and change.strip() == lines[key].strip():
        body = body.replace(lines[key] + "\n", "").replace(lines[key], "")        # the line is left out
    elif key in lines:
        body = body.replace(lines[key], change)
    else:
        body = body.rstrip("\n") + "\n" + change + "\n"
    with pytest.raises(WorkflowError, match=message):
        load_text(wrap(body), check_tools=False)


def test_the_objective_is_literal_bounded_text_without_placeholders():
    with pytest.raises(WorkflowError, match="literal text"):
        load_text(wrap(AGENT.replace("the login form", "{host.url}")), check_tools=False)
    with pytest.raises(WorkflowError, match="limit is 300"):
        load_text(wrap(AGENT.replace("Find and", "x" * 400)), check_tools=False)
    with pytest.raises(WorkflowError, match="needs text"):
        load_text(wrap(AGENT.replace("Find and confirm error-based SQL injection in the login form", "''")),
                  check_tools=False)


def test_an_objective_has_hidden_characters_removed():
    wf = load_text(wrap(AGENT.replace("Find", "Fi\u200bnd\U000e0041")), check_tools=False)
    assert next(n for n in walk(wf.steps) if isinstance(n, Agent)).objective.startswith("Find and confirm")


def test_a_named_knowledge_pack_must_exist_when_tools_are_checked(home):
    text = wrap(AGENT + "  knowledge: [mine]\n")
    with pytest.raises(WorkflowError, match="'mine' is not available"):
        load_text(text, check_tools=True)
    make_pack(home, "mine", **{"n.md": "note"})
    assert load_text(text, check_tools=True).steps[0].knowledge == ["mine"]


def test_steps_can_read_an_agent_result_and_describe_shows_it():
    text = wrap(AGENT + "  then:\n    - capability: cve_correlation\n      when: steps.sqli.ok\n")
    wf = load_text(text, check_tools=False)
    out = describe(wf)
    assert "MODEL AGENT for" in out and "web_param_discovery, web_vuln_scan" in out and "at most 5 replies, 8 runs" in out
    with pytest.raises(WorkflowError, match="step ids"):
        load_text(wrap(AGENT + "  then:\n    - capability: cve_correlation\n      when: steps.nope.ok\n"),
                  check_tools=False)


# ── running ────────────────────────────────────────────────────────────────

def run_agent(text, report=None, *, agent="given", rows=None, wf_check=False):
    wf = load_text(text, check_tools=wf_check)
    view = ListFindings(list(rows or []))
    ex = FakeExecutor(view)
    seen = []

    async def call(node, calls):
        seen.append((node.id, calls))
        if isinstance(report, Exception):
            raise report
        return report

    runner = WorkflowRunner(ex, view, engagement=NS(target="app.test"), target_type="domain", engagement_id="e1",
                            agent=call if agent == "given" else None, agent_off="no model here")
    return asyncio.run(runner.run(wf)), ex, seen


def done(**kw):
    base = dict(objective_id="agent-sqli", status="completed", summary="confirmed", findings_count=2,
                tool_calls=["web_param_discovery:success", "web_vuln_scan:success", "web_vuln_scan:rejected"])
    return ObjectiveReport(**{**base, **kw})


def test_a_finished_agent_runs_then_and_counts_only_the_tools_that_ran():
    res, ex, seen = run_agent(wrap(AGENT + "  then:\n    - capability: cve_correlation\n"), done())
    assert seen == [("sqli", 8)] and [c["cap"] for c in ex.calls] == ["cve_correlation"]
    rec = res.records[0]
    assert (rec.kind, rec.status, rec.findings, rec.detail) == ("agent", "success", 2, "confirmed")
    assert res.runs == 2 + 1 and res.status == "complete" and res.counts() == {"ok": 2}


def test_a_failed_agent_runs_on_failure_and_marks_the_run_partial():
    res, ex, _ = run_agent(wrap(AGENT + "  then:\n    - capability: cve_correlation\n  on_failure:\n"
                                "    - capability: web_path_discovery\n"), done(status="failed", summary="no luck"))
    assert [c["cap"] for c in ex.calls] == ["web_path_discovery"] and res.status == "partial"


def test_a_later_condition_can_read_the_agents_result():
    res, ex, _ = run_agent(wrap(AGENT + "- capability: cve_correlation\n  when: steps.sqli.ok and steps.sqli.findings >= 2\n"),
                           done())
    assert [c["cap"] for c in ex.calls] == ["cve_correlation"]


def test_without_a_model_the_step_is_skipped_with_the_reason_and_neither_branch_runs():
    res, ex, _ = run_agent(wrap(AGENT + "  then:\n    - capability: cve_correlation\n  on_failure:\n"
                                "    - capability: web_path_discovery\n"), agent=None)
    assert ex.calls == [] and res.status == "complete"
    assert (res.records[0].status, res.records[0].detail) == ("skipped", "no model here")


def test_an_agent_that_has_no_model_at_the_moment_is_skipped_too():
    res, ex, _ = run_agent(wrap(AGENT), None)
    assert res.records[0].status == "skipped" and "could not be used" in res.records[0].detail


def test_an_exception_in_the_agent_is_recorded_and_runs_on_failure():
    res, ex, _ = run_agent(wrap(AGENT + "  on_failure:\n    - capability: web_path_discovery\n"), RuntimeError("boom"))
    assert res.records[0].status == "error" and "boom" in res.records[0].detail
    assert [c["cap"] for c in ex.calls] == ["web_path_discovery"]


def test_the_agent_is_given_no_more_runs_than_the_file_has_left():
    text = wrap("- capability: port_scan\n" + AGENT)
    res, _, seen = run_agent(text, done())
    assert seen == [("sqli", 8)]
    wf = load_text(text, check_tools=False)
    wf.max_runs = 3                                    # the file's ceiling leaves 2 after the port scan
    view = ListFindings([])
    runner = WorkflowRunner(FakeExecutor(view), view, engagement=NS(target="app.test"), target_type="domain",
                            engagement_id="e1", agent=lambda n, c: _coro_value(seen.append(c) or done()))
    asyncio.run(runner.run(wf))
    assert seen[-1] == 2


async def _coro_value(v):
    return v


def test_a_loop_runs_the_agent_once_per_item_up_to_its_ceiling():
    text = wrap("- foreach: \"findings(type='web_host')\"\n  as: h\n  max_items: 2\n  do:\n"
                + "\n".join("    " + line for line in AGENT.strip().splitlines()))
    rows = [{"type": "web_host", "target": f"h{i}.test"} for i in range(5)]
    res, _, seen = run_agent(text, done(), rows=rows)
    assert len(seen) == 2


# ── the agent itself ───────────────────────────────────────────────────────

def narrow(**kw):
    spec = dict(id="sqli", objective="Find SQLi", done_when="confirmed", capabilities=["web_vuln_scan"],
                knowledge=[], max_iterations=4, max_tool_calls=3)
    return NS(**{**spec, **kw})


def make(replies, settings=None):
    router, provider = _scripted(replies)
    agent, engine, _ = _make_agent(router)
    tasks = []
    engine.execute_task = MagicMock(side_effect=lambda t: tasks.append(t) or _coro(TaskResult(task_id="t", status="success")))
    if settings is not None:
        agent._settings = settings
    return agent, provider, tasks


def go(agent, spec):
    return asyncio.run(agent.run_narrow(spec, MagicMock(), "e1", "app.test", "domain", "goal"))


def test_a_narrow_job_sees_only_its_capabilities_and_no_workflows():
    agent, provider, _ = make(['{"done": true, "summary": "s"}'])
    agent._workflows.block = MagicMock(return_value="WORKFLOW LIST")
    go(agent, narrow())
    prompt = provider.complete.call_args_list[0].args[0]
    assert "web_vuln_scan" in prompt and "Find SQLi" in prompt
    assert "port_scan (" not in prompt and "WORKFLOW LIST" not in prompt
    assert agent._narrow is None                      # nothing is left behind for the next objective


def test_a_narrow_job_has_its_own_notes_and_not_the_engagements(home):
    make_pack(home, "sqli-notes", **{"n.md": "Try a single quote first."})
    make_pack(home, "other", **{"n.md": "engagement-wide note"})
    settings = NS(knowledge_packs="other", context_share=0.25, local_context_tokens=32768,
                  model_context_windows={}, context_budget_tokens=None)
    agent, provider, _ = make(['{"done": true, "summary": "s"}'], settings)
    go(agent, narrow(knowledge=["sqli-notes"]))
    prompt = provider.complete.call_args_list[0].args[0]
    assert "Try a single quote first." in prompt and "engagement-wide note" not in prompt


def test_a_narrow_job_is_stopped_at_its_own_tool_call_ceiling_and_reply_ceiling():
    run = '{"tool": "web_vuln_scan", "options": {"port": %d}}'
    agent, _, tasks = make([run % n for n in range(1, 12)])
    report = go(agent, narrow(max_tool_calls=2, max_iterations=9))
    assert len(tasks) == 2 and "ceiling" in report.summary
    agent, provider, tasks = make([run % n for n in range(1, 12)])
    go(agent, narrow(max_tool_calls=9, max_iterations=3))
    assert len(tasks) == 3 and provider.complete.call_count == 3


def test_a_narrow_job_cannot_name_a_capability_outside_its_list():
    agent, provider, tasks = make(['{"tool": "port_scan", "options": {}}', '{"done": true, "summary": "s"}'])
    go(agent, narrow())
    assert tasks == []
    assert "not a tool name" in provider.complete.call_args_list[1].args[0]


def test_a_narrow_job_cannot_call_or_propose_workflows():
    agent, provider, tasks = make(['{"workflow": "quick-scan"}', '{"propose_workflow": "id: x"}',
                                   '{"done": true, "summary": "s"}'])
    agent._workflows.handle = MagicMock()
    go(agent, narrow())
    agent._workflows.handle.assert_not_called()
    assert "workflows are not available to this job" in provider.complete.call_args_list[1].args[0]


def test_an_ordinary_objective_after_a_narrow_job_is_unchanged():
    agent, provider, _ = make(['{"done": true, "summary": "s"}', '{"done": true, "summary": "s"}'])
    go(agent, narrow())
    asyncio.run(agent.run_objective(MagicMock(id="o", description="d", done_when="x"), MagicMock(), "e1",
                                    "app.test", "domain", "goal"))
    assert "port_scan (" in provider.complete.call_args_list[1].args[0]


def test_what_the_job_concluded_reaches_the_objectives_that_follow():
    agent, _, _ = make(['{"done": true, "summary": "confirmed one"}'])
    agent._memory.get_completed_capabilities.return_value = ["web_vuln_scan"]
    go(agent, narrow())
    assert any("Find SQLi" in line and "confirmed one" in line for line in agent._objective_log["e1"])


def test_without_a_model_run_narrow_returns_none():
    agent, _, _ = make([])
    agent.is_available = lambda: False                  # type: ignore[method-assign]
    assert go(agent, narrow()) is None


# ── the model's own call of a workflow ─────────────────────────────────────

def test_a_workflow_the_model_called_skips_its_agent_steps_with_that_reason(tmp_path, monkeypatch):
    from redops.workflows.agent_tool import WorkflowTool
    monkeypatch.setenv("REDOPS_WORKFLOWS_DIR", str(tmp_path))
    (tmp_path / "w.yaml").write_text(wrap(AGENT), encoding="utf-8")
    from redops.core.task_contract import LoopGuard
    view = ListFindings([])
    tool = WorkflowTool(FakeExecutor(view), MagicMock(), NS(workflow_proposals_enabled=False))
    tool._memory = MagicMock()
    import redops.workflows.agent_tool as at
    monkeypatch.setattr(at, "StoreFindings", lambda memory, eid: view)
    out = asyncio.run(tool.handle({"workflow": "w"}, engagement=NS(target="app.test"), target_type="domain",
                                  engagement_id="e1", target="app.test", guard=LoopGuard(5, 5),
                                  is_cancelled=lambda: False))
    assert "skipped" in out.feedback and "not from one the model called" in out.feedback


# ── plan and engagement loop ───────────────────────────────────────────────

def test_the_plan_lists_the_agent_its_capabilities_and_ceilings_and_the_digest_covers_them():
    from redops.preflight import build_preflight
    from redops.core.scope_gate import ScopeDefinition
    from redops.runbooks.library import get_runbook as rb

    def plan(text, llm=True):
        scope = ScopeDefinition(cidr_ranges=["10.0.0.0/8"], domains=["app.test"], allowed_ports=[80, 443])
        return build_preflight(target="app.test", scope_definition=scope, runbook=rb("web-surface"),
                               settings=NS(llm_enabled=llm), enforce_ports=True,
                               workflow=load_text(text, check_tools=False))
    one = plan(wrap(AGENT))
    assert one.workflow["agents"][0]["max_tool_calls"] == 8
    assert {c["id"] for c in one.workflow["capabilities"]} == {"web_param_discovery", "web_vuln_scan"}
    assert "MODEL AGENT sqli" in one.render() and "at most 5 replies, 8 runs" in one.render()
    assert plan(wrap(AGENT.replace("max_tool_calls: 8", "max_tool_calls: 9"))).digest != one.digest
    off = plan(wrap(AGENT), llm=False)
    assert any("need a model and will be skipped" in w for w in off.warnings)


def test_the_engagement_loop_starts_the_agent_with_the_runs_left_and_skips_it_with_no_model():
    from redops.core.agent_loop import AgentLoop
    wf = load_text(wrap(AGENT), check_tools=False)

    def loop(cyber):
        lp = AgentLoop.__new__(AgentLoop)
        lp._planner, lp._engine, lp._memory = MagicMock(), MagicMock(), MagicMock()
        lp._aborted, lp._cyber_agent = False, cyber
        lp._workflow, lp._workflow_audit, lp.workflow_result = wf, None, None
        return lp

    eng = NS(target="app.test", goal_description="goal")
    cyber = MagicMock()
    cyber.is_available.return_value = True
    cyber.run_narrow.return_value = _coro(done())
    lp = loop(cyber)
    asyncio.run(lp._run_start_workflow(eng, "e1", "domain"))
    spec = cyber.run_narrow.call_args.args[0]
    assert spec.max_tool_calls == 8 and cyber.run_narrow.call_args.args[1:4] == (eng, "e1", "app.test")
    assert lp.workflow_result.records[0].status == "success"

    lp = loop(None)
    asyncio.run(lp._run_start_workflow(eng, "e1", "domain"))
    assert lp.workflow_result.records[0].status == "skipped" and "no model" in lp.workflow_result.records[0].detail
