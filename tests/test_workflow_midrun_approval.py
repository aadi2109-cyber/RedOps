"""Follow-up B: a workflow the model proposes can be approved or rejected while the run is going."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace as NS
from unittest import mock

import pytest

from redops import main as cli
from redops.core import events as E
from redops.core.event_bus import EventBus
from redops.core.task_contract import LoopGuard
from redops.tui import bridge as B
from redops.workflows import agent_tool, registry
from redops.workflows.agent_tool import WorkflowTool
from redops.workflows.findings import ListFindings
from redops.workflows.loader import WorkflowError

from tests.test_workflows import FakeExecutor
from tests.test_workflow_tool import GOOD_YAML, wf_dir  # noqa: F401  (fixture)


def propose_with(on_proposed):
    view = ListFindings()
    t = WorkflowTool(FakeExecutor(view), memory=object(), settings=NS(workflow_proposals_enabled=True),
                     on_proposed=on_proposed)
    with mock.patch.object(agent_tool, "StoreFindings", lambda memory, eid: view):
        return asyncio.run(t.handle({"propose_workflow": GOOD_YAML}, engagement=NS(target="app.test"),
                                    target_type="domain", engagement_id="eng-1", target="app.test", guard=LoopGuard()))


# ── what the model is told ─────────────────────────────────────────────────

def test_nobody_listening_leaves_the_proposal_pending(wf_dir):
    out = propose_with(None)
    assert out.tag == "workflow:proposed" and "approves it" in out.feedback


def test_an_approval_during_the_run_tells_the_model_it_can_call_the_workflow(wf_dir):
    out = propose_with(lambda prop: registry.approve(prop.id))
    assert out.tag == "workflow:approved" and "call it" in out.feedback
    assert "quick-scan" in registry.load_registry().workflows


def test_a_rejection_during_the_run_tells_the_model(wf_dir):
    out = propose_with(lambda prop: registry.reject(prop.id))
    assert out.tag == "workflow:rejected" and registry.list_proposals() == []


def test_leaving_it_for_later_or_a_failing_listener_keeps_it_pending(wf_dir):
    assert propose_with(lambda prop: None).tag == "workflow:proposed"
    registry.reject("quick-scan")

    def boom(prop):
        raise RuntimeError("no terminal")
    assert propose_with(boom).tag == "workflow:proposed"
    assert [p.id for p in registry.list_proposals()] == ["quick-scan"]


# ── registry: the operator decides on the file they were shown ──────────────

def test_approve_refuses_a_file_that_changed_after_it_was_shown(wf_dir):
    prop = registry.propose(GOOD_YAML)
    shown = prop.workflow.sha256
    prop.path.write_text(GOOD_YAML + "\n# edited\n", encoding="utf-8")
    with pytest.raises(WorkflowError, match="changed after it was shown"):
        registry.approve("quick-scan", expect_sha256=shown)
    assert registry.load_registry().workflows == {} and registry.get_proposal("quick-scan")
    registry.approve("quick-scan", expect_sha256=registry.get_proposal("quick-scan").workflow.sha256)
    assert "quick-scan" in registry.load_registry().workflows


# ── CLI ────────────────────────────────────────────────────────────────────

def _event(pid="quick-scan"):
    return E.Event(type=E.WORKFLOW_PROPOSED, engagement_id="eng-1", publisher="cyber_agent",
                   payload={"proposal_id": pid})


def _answer(monkeypatch, text, tty=True):
    monkeypatch.setattr("sys.stdin", mock.MagicMock(isatty=lambda: tty, readline=lambda: text + "\n"))
    monkeypatch.setattr("builtins.input", lambda *a: text)


def test_cli_y_installs_it_n_rejects_it_and_anything_else_leaves_it(wf_dir, monkeypatch, tmp_path):
    monkeypatch.setenv("REDOPS_OPERATOR_LOG_PATH", str(tmp_path / "op.jsonl"))
    from redops.config import get_settings
    get_settings.cache_clear() if hasattr(get_settings, "cache_clear") else None
    registry.propose(GOOD_YAML, engagement_id="eng-1")
    _answer(monkeypatch, "")
    cli._proposal_handler(_event())
    assert [p.id for p in registry.list_proposals()] == ["quick-scan"]
    _answer(monkeypatch, "n")
    cli._proposal_handler(_event())
    assert registry.list_proposals() == [] and registry.load_registry().workflows == {}
    registry.propose(GOOD_YAML, engagement_id="eng-1")
    _answer(monkeypatch, "y")
    cli._proposal_handler(_event())
    assert "quick-scan" in registry.load_registry().workflows


def test_cli_without_a_terminal_never_approves(wf_dir, monkeypatch, tmp_path):
    monkeypatch.setenv("REDOPS_OPERATOR_LOG_PATH", str(tmp_path / "op.jsonl"))
    registry.propose(GOOD_YAML, engagement_id="eng-1")
    _answer(monkeypatch, "y", tty=False)
    cli._proposal_handler(_event())
    assert registry.load_registry().workflows == {}
    assert [p.id for p in registry.list_proposals()] == ["quick-scan"]


def test_cli_handler_ignores_a_proposal_that_is_gone(wf_dir, monkeypatch):
    _answer(monkeypatch, "y")
    cli._proposal_handler(_event("nope"))           # must not raise
    assert registry.load_registry().workflows == {}


def test_runtime_subscribes_the_handler_only_when_given():
    import inspect
    from redops import runtime
    sig = inspect.signature(runtime.run_engagement)
    assert sig.parameters["proposal_handler"].default is None


def test_the_event_is_listed_so_printers_and_the_stream_see_it():
    assert E.WORKFLOW_PROPOSED in E.ALL_EVENT_TYPES
    tag, level, text = B.describe_event(_event())
    assert tag == "WORKFLOW:PENDING" and level == "gate" and "quick-scan" in text


# ── the event itself, from the agent ───────────────────────────────────────

def test_the_agent_publishes_the_event_with_what_the_workflow_can_run(wf_dir):
    from redops.core.cyber_agent import CyberAgent
    seen = []
    bus = EventBus()
    bus.subscribe(E.WORKFLOW_PROPOSED, seen.append)
    prop = registry.propose(GOOD_YAML, engagement_id="eng-1")
    agent = CyberAgent.__new__(CyberAgent)
    agent._bus = bus
    agent._announce_proposal(prop)
    p = seen[0].payload
    assert seen[0].engagement_id == "eng-1" and p["proposal_id"] == "quick-scan"
    assert p["capabilities"] == ["http_probe", "port_scan"] and p["max_runs"] > 0 and p["sha256"]


# ── TUI bridge ─────────────────────────────────────────────────────────────

def test_bridge_lists_and_decides_proposals_for_its_engagement(wf_dir, tmp_path):
    registry.propose(GOOD_YAML, engagement_id="eng-1")
    registry.propose(GOOD_YAML.replace("quick-scan", "other"), engagement_id="eng-2")
    br = B.Bridge(lambda obj: None)
    rows = br._proposals("eng-1")
    assert [r["proposal_id"] for r in rows] == ["quick-scan"] and rows[0]["capabilities"] == ["http_probe", "port_scan"]
    with mock.patch.object(B, "_settings", return_value=NS(operator_log_path=str(tmp_path / "op.jsonl"))):
        with pytest.raises(ValueError, match="changed after"):
            br.m_proposal_decide("eng-1", "quick-scan", True, sha256="0" * 64)
        out = br.m_proposal_decide("eng-1", "quick-scan", True, sha256=rows[0]["sha256"])
        assert out["decision"] == "approved" and out["actor"] == B.ACTOR
        assert "quick-scan" in registry.load_registry().workflows
        assert br.m_proposal_decide("eng-2", "other", False)["decision"] == "rejected"
        with pytest.raises(ValueError):
            br.m_proposal_decide("eng-2", "other", False)
    assert br._proposals("eng-1") == []
