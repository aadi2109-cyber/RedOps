"""Step 6 of the extensibility plan: workflows as a model tool, proposals, and `redops start --workflow`."""
from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace as NS
from unittest import mock

import pytest
from typer.testing import CliRunner

from redops.core.cyber_agent import CyberAgent
from redops.core.scope_gate import ScopeDefinition
from redops.core.task_contract import LoopGuard
from redops.preflight import build_preflight
from redops.runbooks.library import get_runbook
from redops.workflows import agent_tool, registry
from redops.workflows.agent_tool import WorkflowTool
from redops.workflows.findings import ListFindings
from redops.workflows.loader import WorkflowError, load_text

from tests.test_workflows import FakeExecutor, wrap

GOOD = wrap("- id: scan\n  capability: port_scan\n  then: [{id: web, capability: http_probe}]")
GOOD_YAML = "id: quick-scan\ninfo: {name: Quick scan, description: Ports then a probe}\n" + GOOD.split("\n", 1)[1]


@pytest.fixture()
def wf_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("REDOPS_WORKFLOWS_DIR", str(tmp_path / "wf"))
    return tmp_path / "wf"


def install(wf_dir, name="quick-scan", text=GOOD_YAML):
    wf_dir.mkdir(parents=True, exist_ok=True)
    (wf_dir / f"{name}.yaml").write_text(text.replace("id: quick-scan", f"id: {name}"), encoding="utf-8")


def tool(settings=None, audit=None, view=None):
    view = view or ListFindings()
    ex = FakeExecutor(view)
    t = WorkflowTool(ex, memory=object(), settings=settings or NS(workflow_proposals_enabled=False), audit=audit)
    return t, ex, view


def handle(t, choice, view, guard=None):
    with mock.patch.object(agent_tool, "StoreFindings", lambda memory, eid: view):
        return asyncio.run(t.handle(choice, engagement=NS(target="app.test"), target_type="domain",
                                    engagement_id="eng-1", target="app.test", guard=guard or LoopGuard()))


# ── registry ───────────────────────────────────────────────────────────────

def test_installed_workflows_are_read_from_the_directory_and_broken_files_are_reported(wf_dir):
    install(wf_dir)
    (wf_dir / "broken.yaml").write_text("id: broken\nsteps: []", encoding="utf-8")
    reg = registry.load_registry()
    assert list(reg.workflows) == ["quick-scan"]
    assert len(reg.errors) == 1 and "broken.yaml" in reg.errors[0][0]
    assert reg.get("nope") is None and reg.get(["x"]) is None


def test_a_missing_directory_means_no_workflows(wf_dir):
    assert registry.load_registry().workflows == {}


def test_a_proposal_is_saved_apart_and_cannot_be_called(wf_dir):
    events = []
    prop = registry.propose(GOOD_YAML, engagement_id="e1", audit=lambda ev, **kw: events.append((ev, kw)))
    assert prop.id == "quick-scan" and prop.path.parent.name == "proposed"
    assert oct(prop.path.stat().st_mode & 0o777) == "0o600"
    assert registry.load_registry().workflows == {}          # nothing is installed
    assert events[0][0] == "workflow_proposed" and events[0][1]["workflow"] == "quick-scan"
    assert [p.id for p in registry.list_proposals()] == ["quick-scan"]


def test_a_proposal_that_does_not_validate_or_collides_is_refused(wf_dir):
    with pytest.raises(WorkflowError, match="unknown capability"):
        registry.propose(wrap("- capability: nope"))
    install(wf_dir)
    with pytest.raises(WorkflowError, match="already installed"):
        registry.propose(GOOD_YAML)
    registry.propose(GOOD_YAML.replace("quick-scan", "other"))
    with pytest.raises(WorkflowError, match="already waiting"):
        registry.propose(GOOD_YAML.replace("quick-scan", "other"))


def test_pending_proposals_are_capped(wf_dir):
    for i in range(registry.MAX_PENDING):
        registry.propose(GOOD_YAML.replace("quick-scan", f"p{i}"))
    with pytest.raises(WorkflowError, match="already waiting"):
        registry.propose(GOOD_YAML.replace("quick-scan", "one-more"))


def test_approving_installs_and_records_it_and_rejecting_deletes(wf_dir):
    events = []
    audit = lambda ev, **kw: events.append((ev, kw))   # noqa: E731
    registry.propose(GOOD_YAML, engagement_id="e1")
    wf = registry.approve("quick-scan", actor="operator(cli)", audit=audit)
    assert wf.id == "quick-scan" and (wf_dir / "quick-scan.yaml").exists()
    assert registry.list_proposals() == [] and "quick-scan" in registry.load_registry().workflows
    assert events[0][0] == "workflow_approved" and events[0][1]["modified_since_proposal"] is False

    registry.propose(GOOD_YAML.replace("quick-scan", "bad-idea"))
    registry.reject("bad-idea", audit=audit)
    assert registry.list_proposals() == [] and events[-1][0] == "workflow_rejected"


def test_an_edit_after_proposing_is_allowed_but_recorded_and_a_broken_edit_is_refused(wf_dir):
    events = []
    audit = lambda ev, **kw: events.append((ev, kw))   # noqa: E731
    prop = registry.propose(GOOD_YAML)
    prop.path.write_text(GOOD_YAML + "# edited\n", encoding="utf-8")
    registry.approve("quick-scan", audit=audit)
    assert events[0][1]["modified_since_proposal"] is True

    prop = registry.propose(GOOD_YAML.replace("quick-scan", "second"))
    prop.path.write_text("id: second\nsteps: []", encoding="utf-8")
    with pytest.raises(WorkflowError, match="no longer validates"):
        registry.approve("second")
    assert not (wf_dir / "second.yaml").exists()


def test_proposal_ids_from_the_command_line_cannot_escape_the_directory(wf_dir):
    for bad in ("../x", "a/b", "", "UP", None):
        with pytest.raises(WorkflowError):
            registry.get_proposal(bad)


# ── the model-facing tool ──────────────────────────────────────────────────

def test_the_prompt_block_lists_installed_workflows_and_only_shows_the_format_when_proposals_are_on(wf_dir):
    assert tool()[0].block() == ""
    install(wf_dir)
    block = tool()[0].block()
    assert "quick-scan" in block and "port_scan" in block and "propose_workflow" not in block
    on = tool(NS(workflow_proposals_enabled=True))[0].block()
    assert "propose_workflow" in on and "max_rounds" in on
    assert tool(NS(workflow_proposals_enabled=True))[0].registry().workflows.keys() == {"quick-scan"}


def test_the_model_runs_an_installed_workflow_in_one_action(wf_dir):
    install(wf_dir)
    t, ex, view = tool()
    out = handle(t, {"workflow": "quick-scan"}, view)
    assert [c["cap"] for c in ex.calls] == ["port_scan", "http_probe"]
    assert out.ran and out.ok and not out.rejected and out.tag == "workflow:quick-scan:complete"
    assert out.feedback.startswith("WORKFLOW quick-scan: COMPLETE") and len(out.feedback.splitlines()) == 3


def test_an_unknown_workflow_is_rejected_and_names_the_installed_ones(wf_dir):
    install(wf_dir)
    t, ex, view = tool()
    out = handle(t, {"workflow": "../../etc/passwd"}, view)
    assert out.rejected and "quick-scan" in out.feedback and ex.calls == []
    assert handle(t, {"workflow": 7}, view).rejected


def test_the_same_workflow_twice_in_a_row_is_stopped_by_the_loop_guard(wf_dir):
    install(wf_dir)
    t, ex, view = tool()
    guard = LoopGuard()
    assert not handle(t, {"workflow": "quick-scan"}, view, guard).rejected
    again = handle(t, {"workflow": "quick-scan"}, view, guard)
    assert again.rejected and "not run" in again.feedback


def test_a_workflow_never_skips_the_executor_so_a_refused_step_stops_its_branch(wf_dir):
    install(wf_dir)
    t, ex, view = tool()
    ex.script = {"port_scan": "blocked"}
    out = handle(t, {"workflow": "quick-scan"}, view)
    assert [c["cap"] for c in ex.calls] == ["port_scan"]          # the child did not run
    assert not out.ok and out.tag.endswith(":partial")


def test_the_feedback_to_the_model_is_bounded(wf_dir):
    steps = "".join(f"  - id: s{i}\n    capability: port_scan\n" for i in range(60))
    install(wf_dir, text="id: quick-scan\nsteps:\n" + steps)
    t, ex, view = tool()
    out = handle(t, {"workflow": "quick-scan"}, view)
    assert len(out.feedback) <= 2200 and "more entries" in out.feedback


def test_proposals_are_refused_unless_the_operator_turned_them_on(wf_dir):
    t, _, view = tool()
    out = handle(t, {"propose_workflow": GOOD_YAML}, view)
    assert out.rejected and "not enabled" in out.feedback
    assert registry.list_proposals() == []


def test_a_proposal_is_saved_for_the_operator_and_the_model_is_told_it_cannot_run_yet(wf_dir):
    events = []
    t, ex, view = tool(NS(workflow_proposals_enabled=True), audit=lambda ev, **kw: events.append(ev))
    out = handle(t, {"propose_workflow": GOOD_YAML}, view)
    assert not out.rejected and out.tag == "workflow:proposed" and "approves it" in out.feedback
    assert [p.id for p in registry.list_proposals()] == ["quick-scan"]
    assert ex.calls == [] and events == ["workflow_proposed"]
    # it still cannot be run
    assert handle(t, {"workflow": "quick-scan"}, view, LoopGuard()).rejected


def test_a_bad_proposal_gets_the_reason_back_and_the_per_engagement_limit_holds(wf_dir):
    t, _, view = tool(NS(workflow_proposals_enabled=True))
    out = handle(t, {"propose_workflow": wrap("- capability: nope")}, view)
    assert out.rejected and "unknown capability" in out.feedback
    assert handle(t, {"propose_workflow": "   "}, view).rejected
    for i in range(agent_tool.MAX_PROPOSALS_PER_ENGAGEMENT):
        assert not handle(t, {"propose_workflow": GOOD_YAML.replace("quick-scan", f"p{i}")}, view).rejected
    limited = handle(t, {"propose_workflow": GOOD_YAML.replace("quick-scan", "p9")}, view)
    assert limited.rejected and "at most" in limited.feedback


def test_a_proposal_cannot_set_scope_or_approvals(wf_dir):
    t, _, view = tool(NS(workflow_proposals_enabled=True))
    evil = wrap("- capability: port_scan\n  with: {target: evil.test, approved: true}")
    out = handle(t, {"propose_workflow": evil}, view)
    assert out.rejected and registry.list_proposals() == []


# ── reply parsing ──────────────────────────────────────────────────────────

@pytest.fixture()
def agent():
    return CyberAgent.__new__(CyberAgent)


def test_the_reply_may_be_a_tool_a_workflow_or_a_proposal_but_only_one(agent):
    assert agent._parse_choice_checked('{"workflow": "quick-scan"}')[0] == {"workflow": "quick-scan"}
    assert agent._parse_choice_checked('{"propose_workflow": "id: x"}')[0] is not None
    assert agent._parse_choice_checked('{"tool": "port_scan"}')[0] is not None
    choice, why = agent._parse_choice_checked('{"tool": "port_scan", "workflow": "quick-scan"}')
    assert choice is None and "only one" in why
    for bad in ('{"workflow": ""}', '{"workflow": 3}', '{"propose_workflow": ["x"]}'):
        assert agent._parse_choice_checked(bad)[0] is None


# ── preflight ──────────────────────────────────────────────────────────────

def _plan(workflow=None, ports=(80, 443)):
    scope = ScopeDefinition(cidr_ranges=["10.0.0.0/8"], domains=["app.test"], allowed_ports=list(ports))
    return build_preflight(target="app.test", scope_definition=scope, runbook=get_runbook("web-surface"),
                           settings=NS(llm_enabled=True), enforce_ports=True, workflow=workflow)


def test_the_plan_shows_the_workflow_and_the_digest_covers_its_file():
    base = _plan()
    one = _plan(load_text(GOOD_YAML, check_tools=False))
    other = _plan(load_text(GOOD_YAML + "# changed\n", check_tools=False))
    assert not base.workflow and one.workflow["id"] == "quick-scan"
    assert "quick-scan" in one.render() and "port_scan" in one.render()
    assert len({base.digest, one.digest, other.digest}) == 3     # confirming one plan does not confirm another
    assert one.requires_confirmation


def test_a_workflow_capability_that_cannot_run_is_a_warning_in_the_plan():
    wf = load_text(wrap("- capability: web_path_discovery"), check_tools=False)
    plan = _plan(wf, ports=(2222,))        # the capability's default web port is outside the allowed ports
    assert plan.workflow["capabilities"][0]["blocked"]
    assert any("workflow w:" in w for w in plan.warnings)


# ── command line ───────────────────────────────────────────────────────────

@pytest.fixture()
def cli():
    from redops.main import app
    return lambda *args, **kw: CliRunner().invoke(app, list(args), **kw)


def test_workflow_commands_list_show_approve_and_reject(wf_dir, cli):
    install(wf_dir, "mine")
    out = cli("workflow", "list")
    assert out.exit_code == 0 and "mine" in out.output

    registry.propose(GOOD_YAML)
    assert "quick-scan" in cli("workflow", "proposals").output
    shown = cli("workflow", "show", "quick-scan")
    assert shown.exit_code == 0 and "port_scan" in shown.output and "file as proposed" in shown.output

    # no terminal and no --yes: refuses to install
    refused = cli("workflow", "approve", "quick-scan")
    assert refused.exit_code == 1 and "quick-scan" not in registry.load_registry().workflows

    done = cli("workflow", "approve", "quick-scan", "--yes")
    assert done.exit_code == 0 and "quick-scan" in registry.load_registry().workflows

    registry.propose(GOOD_YAML.replace("quick-scan", "nope"))
    assert cli("workflow", "reject", "nope").exit_code == 0 and registry.list_proposals() == []
    assert cli("workflow", "show", "ghost").exit_code == 1


def test_a_bad_workflow_file_ends_plan_with_exit_2(tmp_path, cli):
    bad = tmp_path / "bad.yaml"
    bad.write_text("id: w\nsteps: []", encoding="utf-8")
    scope = tmp_path / "scope.yaml"
    scope.write_text("cidr_ranges: ['127.0.0.0/8']\n", encoding="utf-8")
    out = cli("plan", "--target", "127.0.0.1", "--scope", str(scope), "--workflow", str(bad))
    assert out.exit_code == 2 and "non-empty" in out.output     # the workflow was the reason, not a missing option


# ── the engagement loop ────────────────────────────────────────────────────

def test_agent_loop_runs_the_attached_workflow_first_and_reports_it():
    from redops.core.agent_loop import AgentLoop

    loop = AgentLoop.__new__(AgentLoop)
    loop._aborted, loop._cyber_agent = False, None
    loop._planner, loop._engine, loop._memory = object(), object(), object()
    wf = load_text(GOOD_YAML, check_tools=False)
    events = []
    loop.set_workflow(wf, audit=lambda ev, **kw: events.append(ev))
    view = ListFindings()
    ex = FakeExecutor(view)

    with mock.patch("redops.core.task_executor.TaskExecutor", lambda *a, **k: ex), \
            mock.patch("redops.workflows.findings.StoreFindings", lambda memory, eid: view):
        asyncio.run(loop._run_start_workflow(NS(target="app.test"), "eng-1", "domain"))
    assert [c["cap"] for c in ex.calls] == ["port_scan", "http_probe"]
    assert loop.workflow_result.status == "complete" and loop.workflow_result.to_dict()["workflow"] == "quick-scan"


def test_a_workflow_that_crashes_is_reported_and_does_not_end_the_engagement():
    from redops.core.agent_loop import AgentLoop

    loop = AgentLoop.__new__(AgentLoop)
    loop._aborted, loop._cyber_agent = False, None
    loop._planner, loop._engine, loop._memory = object(), object(), object()
    loop.set_workflow(load_text(GOOD_YAML, check_tools=False))
    view = ListFindings()
    ex = FakeExecutor(view, {"port_scan": RuntimeError("boom")})

    with mock.patch("redops.core.task_executor.TaskExecutor", lambda *a, **k: ex), \
            mock.patch("redops.workflows.findings.StoreFindings", lambda memory, eid: view):
        asyncio.run(loop._run_start_workflow(NS(target="app.test"), "eng-1", "domain"))
    assert loop.workflow_result.status == "partial"
    assert json.dumps(loop.workflow_result.to_dict())


# ── a whole engagement with --workflow (offline fixture site, no model) ────

def test_an_engagement_runs_the_attached_workflow_through_the_real_engine(tmp_path):
    import os
    from redops import runtime
    from redops.config import get_settings
    from redops.core.event_bus import EventBus
    from redops.core.llm_router import LLMRouter
    from redops.preflight import Confirmation
    from tests.fixture_support import FixtureSite, import_fixture_har, offline_runtime

    wf = load_text(wrap("- id: ports\n  capability: port_scan\n  then:\n    - id: probe\n"
                        "      capability: http_probe\n      when: \"any(type='open_port')\""), check_tools=False)
    EventBus.reset()
    with FixtureSite() as site, mock.patch.dict(os.environ, {"REDOPS_LLM_ENABLED": "false"}):
        scope = ScopeDefinition(cidr_ranges=["127.0.0.0/8"], allowed_ports=[site.port])
        try:
            with offline_runtime(tmp_path, site.port) as llm, \
                    mock.patch.object(LLMRouter, "_decide", side_effect=AssertionError("router decided")):
                plan = build_preflight(target="127.0.0.1", scope_definition=scope, runbook=get_runbook("web-surface"),
                                       settings=get_settings(), enforce_ports=True, workflow=wf)
                assert plan.workflow["id"] == "w"
                summary = runtime.run_engagement(
                    target="127.0.0.1", scope_definition=scope, scope_path=tmp_path / "scope.yaml",
                    runbook="web-surface", gate_handler=lambda e, o: o.approve_gate(
                        e.engagement_id, e.payload.get("phase", e.payload.get("reason"))),
                    question_handler=import_fixture_har, event_printer=lambda e: None,
                    confirmation=Confirmation(plan.digest, "workflow-test"), workflow=wf)
                assert llm.calls == 0
        finally:
            get_settings.cache_clear()
    result = summary["workflow"]
    assert result["workflow"] == "w" and result["status"] == "complete" and result["runs"] == 2
