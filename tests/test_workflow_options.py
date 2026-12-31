"""Follow-up to the extensibility plan: workflows declare options the operator or the model may set.

An option is checked (type, bounds, choices, plain text only), read in steps as {opt.name} and in conditions as
opt.name, and reaches a capability only through ``with:``, which is still validated per capability. It cannot change
scope, approvals, loop ceilings or the target.
"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace as NS
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from redops.core.task_contract import LoopGuard
from redops.workflows.findings import ListFindings
from redops.workflows.loader import WorkflowError, load_text
from redops.workflows.options import OptionError, bind, parse_assignments
from redops.workflows.runner import WorkflowRunner
from tests.test_workflows import FakeExecutor

OPTIONS = """
id: opts
options:
  ports: {type: list, of: int, min: 1, max: 65535, max_items: 3, default: [80, 443], description: Web ports}
  level: {type: string, choices: [medium, high], default: high}
  deep: {type: bool}
  retries: {type: int, min: 0, max: 5, default: 1}
  label: {type: string, required: true}
steps:
  - id: ports
    capability: port_scan
    with: {ports: "{opt.ports}"}
    then:
      - id: scan
        capability: vuln_scan
        when: "opt.deep and count(type='open_port') >= opt.retries"
        with: {severity: "{opt.level}"}
"""


def wf(text=OPTIONS):
    return load_text(text, check_tools=False)


def bound(**supplied):
    return bind(wf(), {"label": "x", **supplied})


# ── declaring ──────────────────────────────────────────────────────────────

def test_declared_options_are_parsed_and_listed_with_defaults():
    with pytest.raises(OptionError):                      # label has no default and is required
        bind(wf(OPTIONS))
    assert "label" not in wf().values and wf().values["level"] == "high"
    w = bound()
    assert w.values == {"ports": [80, 443], "level": "high", "deep": False, "retries": 1, "label": "x"}
    assert set(w.params) == {"ports", "level", "deep", "retries", "label"}


@pytest.mark.parametrize("decl, message", [
    ("a: {type: dict}", "needs a type"),
    ("a: 5", "needs a type"),
    ("a: {type: int}", "needs a default, or required: true"),
    ("a: {type: int, default: 1, required: true}", "cannot also be required"),
    ("a: {type: int, default: 9, max: 5}", "default: .*5 or less"),
    ("a: {type: int, default: 1, min: 10}", "default: .*10 or more"),
    ("a: {type: int, default: true}", "whole number"),
    ("a: {type: string, default: x, choices: [y]}", "one of y"),
    ("a: {type: string, default: 'a{b}'}", "short plain text"),
    ("a: {type: string, default: 1}", "short plain text"),
    ("a: {type: list, default: [1]}", "of: int or of: string"),
    ("a: {type: list, of: int, default: []}", "non-empty list"),
    ("a: {type: list, of: int, default: [1, 2, 3], max_items: 2}", "limit is 2"),
    ("a: {type: list, of: int, default: [1], max_items: 99}", "from 1 to 20"),
    ("a: {type: int, default: 1, choices: [a]}", "unknown keys"),
    ("a: {type: string, default: x, min: 1}", "unknown keys"),
    ("a: {type: list, of: int, default: [1], choices: [a]}", "choices only goes"),
    ("a: {type: list, of: string, default: [x], min: 1}", "min and max only go"),
    ("a: {type: bool, default: 1}", "true or false"),
    ("a: {type: int, default: 1, extra: 1}", "unknown keys"),
    ("A: {type: int, default: 1}", "lowercase"),
    ("a: {type: int, default: 1, min: 99999999}", "within"),
])
def test_a_bad_declaration_is_refused_when_the_file_loads(decl, message):
    text = f"id: x\noptions:\n  {decl}\nsteps:\n  - capability: port_scan\n"
    with pytest.raises(WorkflowError, match=message):
        load_text(text, check_tools=False)


def test_at_most_ten_options():
    many = "\n".join(f"  a{i}: {{type: int, default: 1}}" for i in range(11))
    with pytest.raises(WorkflowError, match="at most 10"):
        load_text(f"id: x\noptions:\n{many}\nsteps:\n  - capability: port_scan\n", check_tools=False)


@pytest.mark.parametrize("step, message", [
    ("- capability: port_scan\n    with: {ports: '{opt.nope}'}", "declared"),
    ("- capability: port_scan\n    when: opt.nope", "declared"),
    ("- capability: port_scan\n    when: opt", "opt.<name>"),
    ("- capability: port_scan\n    with: {ports: '{opt}'}", "declared"),
    ("- foreach: \"findings(type='web_host')\"\n    as: opt\n    max_items: 2\n    do: [{capability: port_scan}]", "other than"),
])
def test_only_declared_options_can_be_read(step, message):
    text = f"id: x\noptions:\n  ports: {{type: list, of: int, default: [80]}}\nsteps:\n  {step}\n"
    with pytest.raises(WorkflowError, match=message):
        load_text(text, check_tools=False)


def test_a_file_without_options_still_loads_and_opt_is_unavailable():
    plain = load_text("id: x\nsteps:\n  - capability: port_scan\n", check_tools=False)
    assert plain.params == {} and plain.values == {}
    with pytest.raises(WorkflowError, match="declared"):
        load_text("id: x\nsteps:\n  - capability: port_scan\n    with: {ports: '{opt.p}'}\n", check_tools=False)


# ── binding values ─────────────────────────────────────────────────────────

def test_supplied_values_replace_defaults_after_checks():
    w = bound(ports=[8080], level="medium", deep=True, retries=0)
    assert w.values == {"ports": [8080], "level": "medium", "deep": True, "retries": 0, "label": "x"}


@pytest.mark.parametrize("supplied, message", [
    ({"nope": 1}, "unknown option"),
    ({"ports": [70000]}, "65535 or less"),
    ({"ports": [0]}, "1 or more"),
    ({"ports": [80, 81, 82, 83]}, "limit is 3"),
    ({"ports": "80"}, "non-empty list"),
    ({"ports": [True]}, "whole number"),
    ({"level": "low"}, "one of medium, high"),
    ({"level": "high\x00"}, "plain text"),
    ({"level": "a" * 101}, "plain text"),
    ({"label": "x; rm -rf"}, "plain text"),
    ({"label": "x\u200b"}, "plain text"),
    ({"label": "x{y}"}, "plain text"),
    ({"deep": "yes"}, "true or false"),
    ({"retries": 6}, "5 or less"),
    ({"retries": "2"}, "whole number"),
])
def test_a_bad_value_is_refused_with_the_reason(supplied, message):
    with pytest.raises(OptionError, match=message):
        bound(**supplied)


def test_a_required_option_must_be_given():
    with pytest.raises(OptionError, match="'label' is required"):
        bind(wf(), {})


def test_values_from_the_command_line_are_read_from_text():
    w = bind(wf(), parse_assignments(["label=x", "ports=8080, 8443", "deep=Yes", "retries=3", "level=medium"]),
             from_text=True)
    assert w.values == {"ports": [8080, 8443], "level": "medium", "deep": True, "retries": 3, "label": "x"}
    for bad, message in [("ports=a,b", "whole numbers"), ("deep=maybe", "true or false"), ("retries=x", "whole number")]:
        with pytest.raises(OptionError, match=message):
            bind(wf(), parse_assignments(["label=x", bad]), from_text=True)


def test_assignments_must_be_name_value_pairs_given_once():
    assert parse_assignments(None) == {} and parse_assignments(["a=1", "b="]) == {"a": "1", "b": ""}
    with pytest.raises(OptionError, match="not NAME=VALUE"):
        parse_assignments(["nope"])
    with pytest.raises(OptionError, match="twice"):
        parse_assignments(["a=1", "a=2"])


def test_binding_does_not_change_the_loaded_file():
    base = wf()
    bind(base, {"label": "x", "level": "medium"})
    assert base.values["level"] == "high"


def test_a_run_without_a_required_option_stops_before_any_step():
    res, ex = run(wf())
    assert ex.calls == [] and res.status == "stopped" and "label" in res.stop_reason


# ── running ────────────────────────────────────────────────────────────────

def run(w, rows=None):
    view = ListFindings(list(rows or []))
    ex = FakeExecutor(view)
    runner = WorkflowRunner(ex, view, engagement=NS(target="app.test"), target_type="domain", engagement_id="e1")
    return asyncio.run(runner.run(w)), ex


def test_steps_receive_the_options_in_with_and_conditions_read_them():
    res, ex = run(bound(ports=[8080, 9000], deep=True, level="medium"),
                  rows=[{"type": "open_port", "port": 8080, "target": "app.test"}])
    assert [c["cap"] for c in ex.calls] == ["port_scan", "vuln_scan"]
    assert ex.calls[0]["options"] == {"ports": [8080, 9000]} and ex.calls[1]["options"] == {"severity": "medium"}


def test_a_condition_on_an_option_skips_the_step():
    res, ex = run(bound(deep=False))
    assert [c["cap"] for c in ex.calls] == ["port_scan"]


def test_an_option_value_still_goes_through_the_capabilitys_own_shape_check():
    text = ("id: x\noptions:\n  lvl: {type: string, default: high}\nsteps:\n  - id: hit\n    capability: exploitation\n"
            "    with: {level: \"{opt.lvl}\"}\n")      # exploitation's level must be a number
    res, ex = run(bind(load_text(text, check_tools=False), {}))
    assert [r.status for r in res.records] == ["refused"] and ex.calls == []


def test_an_option_cannot_name_a_key_the_capability_does_not_allow():
    text = "id: x\noptions:\n  t: {type: string, default: evil.test}\nsteps:\n  - capability: port_scan\n    with: {target: '{opt.t}'}\n"
    with pytest.raises(WorkflowError, match="not allowed"):
        load_text(text, check_tools=False)


# ── the model's call ───────────────────────────────────────────────────────

@pytest.fixture()
def installed(tmp_path, monkeypatch):
    monkeypatch.setenv("REDOPS_WORKFLOWS_DIR", str(tmp_path))
    (tmp_path / "opts.yaml").write_text(OPTIONS, encoding="utf-8")
    return tmp_path


def handle(choice, view=None, guard=None):
    import redops.workflows.agent_tool as at
    from redops.workflows.agent_tool import WorkflowTool
    view = view or ListFindings([{"type": "open_port", "port": 80, "target": "app.test"}])
    tool = WorkflowTool(FakeExecutor(view), MagicMock(), NS(workflow_proposals_enabled=False))
    orig = at.StoreFindings
    at.StoreFindings = lambda memory, eid: view            # type: ignore[assignment,misc]
    try:
        out = asyncio.run(tool.handle(choice, engagement=NS(target="app.test"), target_type="domain",
                                      engagement_id="e1", target="app.test", guard=guard or LoopGuard(20, 20),
                                      is_cancelled=lambda: False))
    finally:
        at.StoreFindings = orig                             # type: ignore[misc]
    return out, tool


def test_the_prompt_lists_each_option_with_its_type_and_default(installed):
    block = handle({"workflow": "nope"})[1].block()
    assert "adding \"options\"" in block and "option ports: list of int, 1..65535, default [80, 443] (Web ports)" in block
    assert "option label: string, required" in block


def test_the_model_runs_a_workflow_with_options(installed):
    out, _ = handle({"workflow": "opts", "options": {"label": "x", "ports": [8080], "deep": True}})
    assert not out.rejected and out.ran


def test_a_bad_option_from_the_model_is_refused_with_what_is_declared(installed):
    for options, message in [({"label": "x", "ports": [99999]}, "65535 or less"), ({}, "'label' is required"),
                             ({"label": "x", "target": "evil"}, "unknown option"), ("nope", "must be an object")]:
        out, _ = handle({"workflow": "opts", "options": options})
        assert out.rejected and message in out.feedback and "Options of opts:" in out.feedback


def test_the_same_workflow_with_different_options_is_not_a_repeat(installed):
    guard = LoopGuard(20, 20)
    one, _ = handle({"workflow": "opts", "options": {"label": "a"}}, guard=guard)
    other, _ = handle({"workflow": "opts", "options": {"label": "b"}}, guard=guard)
    again, _ = handle({"workflow": "opts", "options": {"label": "a"}}, guard=guard)
    assert not one.rejected and not other.rejected and again.rejected


def test_options_only_go_with_a_workflow_reply():
    from tests.test_cyber_agent import _make_agent
    agent, _, _ = _make_agent(MagicMock())
    assert agent._parse_choice_checked('{"workflow": "w", "options": {"a": 1}}')[0] is not None
    for reply in ('{"workflow": "w", "options": "x"}', '{"tool": "port_scan", "options": {"a": 1}, "workflow": "w"}',
                  '{"propose_workflow": "x", "options": {"a": 1}}'):
        choice, why = agent._parse_choice_checked(reply)
        assert choice is None and why


# ── the command line and the plan ──────────────────────────────────────────

@pytest.fixture()
def cli():
    from redops.main import app
    return lambda *args: CliRunner().invoke(app, list(args))


def test_plan_shows_the_options_and_the_digest_covers_them(tmp_path, cli):
    f = tmp_path / "o.yaml"
    f.write_text(OPTIONS, encoding="utf-8")
    scope = tmp_path / "scope.json"
    scope.write_text('{"cidr_ranges": ["10.0.0.0/8"], "domains": ["app.test"], "allowed_ports": [80, 443, 8080]}',
                     encoding="utf-8")
    base = ["plan", "--target", "app.test", "--scope", str(scope), "--workflow", str(f), "--json", "--no-llm"]
    one = cli(*base, "--workflow-option", "label=a")
    two = cli(*base, "--workflow-option", "label=b")
    assert one.exit_code == 0 and two.exit_code == 0, one.output
    import json
    a, b = (json.loads(o.output[o.output.index("{"):]) for o in (one, two))
    assert a["workflow"]["options"]["label"] == "a" and a["digest"] != b["digest"]
    text = cli("plan", "--target", "app.test", "--scope", str(scope), "--workflow", str(f), "--no-llm",
               "--workflow-option", "label=a").output
    assert "option label = a" in text and "option ports = [80, 443]" in text


@pytest.mark.parametrize("args, message", [
    (["--workflow-option", "label=a"], "needs --workflow"),
    (["--workflow", "F", "--workflow-option", "ports=99999", "--workflow-option", "label=a"], "65535 or less"),
    (["--workflow", "F", "--workflow-option", "nope=1", "--workflow-option", "label=a"], "unknown option"),
    (["--workflow", "F"], "'label' is required"),
])
def test_a_bad_option_on_the_command_line_ends_the_command_with_exit_2(tmp_path, cli, args, message):
    f = tmp_path / "o.yaml"
    f.write_text(OPTIONS, encoding="utf-8")
    scope = tmp_path / "scope.json"
    scope.write_text('{"cidr_ranges": ["10.0.0.0/8"], "domains": ["app.test"], "allowed_ports": [80]}', encoding="utf-8")
    out = cli("plan", "--target", "app.test", "--scope", str(scope), "--no-llm", *[str(f) if a == "F" else a for a in args])
    assert out.exit_code == 2 and message in out.output


def test_validate_shows_the_declared_options(tmp_path, cli):
    f = tmp_path / "o.yaml"
    f.write_text(OPTIONS, encoding="utf-8")
    out = cli("workflow", "validate", str(f))
    assert out.exit_code == 0 and "options (set with --workflow-option" in out.output and "level: string" in out.output
