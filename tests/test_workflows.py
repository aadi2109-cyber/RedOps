"""Step 5 of the extensibility plan: workflow files (conditions, else, on_failure, foreach, repeat_until)."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace as NS

import pytest

from redops.core.execution_engine import TaskResult
from redops.core.task_contract import LoopGuard
from redops.workflows import expr
from redops.workflows.findings import ListFindings
from redops.workflows.loader import WorkflowError, load_text
from redops.workflows.runner import WorkflowRunner


# ── expressions ────────────────────────────────────────────────────────────

ROWS = [
    {"type": "open_port", "port": 80, "target": "app.test", "title": "80/tcp http", "severity": "info"},
    {"type": "open_port", "port": 22, "target": "app.test", "title": "22/tcp ssh", "severity": "info"},
    {"type": "vulnerability", "severity": "High", "title": "SQL injection in /login", "target": "app.test"},
]


def ev(text, names=None, rows=ROWS):
    return expr.evaluate(expr.parse(text), expr.Env(ListFindings(list(rows)), names or {}))


def test_findings_functions():
    assert ev("count(type='open_port') == 2")
    assert ev("any(type='vulnerability', severity=['high', 'critical'])")   # case-insensitive, list = any of
    assert not ev("any(type='vulnerability', severity='low')")
    assert ev("80 in values(field='port', type='open_port')")
    assert ev("count(contains='sql') == 1")
    assert [r["port"] for r in ev("findings(type='open_port')")] == [80, 22]


def test_operators_and_precedence():
    assert ev("1 < 2 and 2 <= 2 and 3 > 2 and 3 >= 3 and 1 != 2")
    assert ev("true or false and false")          # and binds tighter than or
    assert not ev("not true or false")
    assert ev("'Apache 2.4' ~ 'apache'")
    assert ev("'a' in ['A', 'b']")
    assert ev("(true or false) and not false")


def test_names_resolve_through_dicts_only():
    names = {"form": {"target": "http://app.test/login", "meta": {"n": 3}}, "steps": {"a": {"ok": True}}}
    assert ev("form.meta.n == 3 and steps.a.ok", names)
    with pytest.raises(expr.ExprError, match="does not exist"):
        ev("form.nope", names)
    with pytest.raises(expr.ExprError, match="does not exist"):
        ev("form.__class__", names)
    with pytest.raises(expr.ExprError, match="not defined"):
        ev("missing == 1", names)


@pytest.mark.parametrize("bad, message", [
    ("__import__('os')", "unknown function"),
    ("open('x')", "unknown function"),
    ("count(x=1)", "no argument 'x'"),
    ("count(type='a', type='b')", "repeats"),
    ("values(type='a')", "needs field"),
    ("count(type='a'", "expected"),
    ("1 +", "unexpected character"),
    ("a.", "expected a name"),
    ("", "empty"),
    ("x" * 600, "longer than"),
    ("(" * 30 + "true" + ")" * 30, "nested too deeply"),
])
def test_bad_expressions_are_refused_at_parse_time(bad, message):
    with pytest.raises(expr.ExprError, match=message):
        expr.parse(bad)


def test_comparing_unlike_things_is_an_error_not_a_crash():
    with pytest.raises(expr.ExprError, match="cannot compare"):
        ev("'a' < 3")


# ── loading ────────────────────────────────────────────────────────────────

GOOD = """
id: web-recon
info: {name: Web recon, description: probe web hosts}
steps:
  - id: ports
    capability: port_scan
    with: {ports: [80, 443]}
    then:
      - id: probe
        capability: http_probe
        when: "any(type='open_port', port=[80, 443, 8080])"
        else:
          - id: nothing
            capability: subdomain_enum
        then:
          - foreach: "findings(type='web_host')"
            as: host
            max_items: 20
            do:
              - capability: web_path_discovery
                with: {ports: ["{host.port}"]}
"""


def bad(text, message, **kw):
    with pytest.raises(WorkflowError, match=message):
        load_text(text, **kw)


def test_a_valid_file_loads_and_reports_its_maximum_runs():
    wf = load_text(GOOD)
    assert wf.id == "web-recon" and wf.name == "Web recon"
    assert wf.max_runs == 1 + 1 + 1 + 20     # port_scan, http_probe, the else step, 20 x path discovery


def wrap(step: str) -> str:
    return "id: w\nsteps:\n" + "\n".join("  " + line for line in step.strip("\n").splitlines()) + "\n"


@pytest.mark.parametrize("step, message", [
    ("- capability: nope", "unknown capability"),
    ("- capability: port_scan\n  bogus: 1", "unknown keys"),
    ("- capability: port_scan\n  with: {wordlist: x}", "not allowed"),
    ("- capability: port_scan\n  with: {target: evil.test}", "scope, approval or limit"),
    ("- capability: port_scan\n  with: {opsec_level: LOUD}", "scope, approval or limit"),
    ("- capability: port_scan\n  foreach: x", "exactly one of"),
    ("- id: a\n  capability: port_scan\n- id: a\n  capability: http_probe", "used twice"),
    ("- capability: port_scan\n  when: \"count(type='x'\"", "expected"),
    ("- capability: port_scan\n  when: \"form.x == 1\"", "not defined here"),
    ("- capability: port_scan\n  with: {ports: ['{host.port}']}", "not a loop variable"),
    ("- capability: port_scan\n  when: \"steps.ghost.ok\"", "step ids"),
    ("- capability: port_scan\n  tool: nope", "unknown tool"),
    ("- capability: port_scan\n  tool: subfinder", "does not provide"),
    ("- foreach: \"findings(type='x')\"\n  do:\n    - capability: port_scan", "max_items is required"),
    ("- foreach: \"findings(type='x')\"\n  max_items: 9999\n  do:\n    - capability: port_scan", "limit is 50"),
    ("- foreach: \"count(type='x')\"\n  max_items: 5\n  do:\n    - capability: port_scan", "findings"),
    ("- foreach: \"findings(type='x')\"\n  as: steps\n  max_items: 5\n  do:\n    - capability: port_scan", "variable name"),
    ("- repeat_until: \"true\"\n  do:\n    - capability: port_scan", "max_rounds is required"),
    ("- repeat_until: \"true\"\n  max_rounds: 11\n  do:\n    - capability: port_scan", "limit is 10"),
    ("- capability: port_scan\n  then: []", "non-empty"),
])
def test_invalid_files_are_refused_with_a_reason(step, message):
    bad(wrap(step), message)


def test_file_level_limits():
    bad("- 1", "mapping")
    bad("id: w\nsteps: []", "non-empty")
    bad("id: Bad Id\nsteps:\n  - capability: port_scan", "lowercase id")
    bad("id: w\nextra: 1\nsteps:\n  - capability: port_scan", "unknown keys")
    bad("id: w\nsteps: [", "not valid YAML")
    bad("id: w\nsteps:\n  - capability: port_scan\n" + "#" * 70000, "limited to")
    many = "id: w\nsteps:\n" + "".join(f"  - capability: port_scan\n    id: s{i}\n" for i in range(101))
    bad(many, "more than 100")
    nest = "id: w\nsteps:\n"
    pad = "  "
    for i in range(7):
        nest += f"{pad}- id: n{i}\n{pad}  capability: port_scan\n{pad}  then:\n"
        pad += "    "
    nest += f"{pad}- capability: port_scan\n"
    bad(nest, "nested deeper")


def test_a_file_that_could_cause_too_many_runs_is_refused():
    text = ("id: w\nsteps:\n  - repeat_until: 'false'\n    max_rounds: 10\n    do:\n"
            "      - foreach: \"findings(type='x')\"\n        max_items: 50\n        do:\n"
            "          - capability: port_scan\n")
    bad(text + "          - capability: http_probe\n", "capability runs; the limit is 500")


def test_a_pinned_tool_must_provide_the_capability_and_is_kept():
    wf = load_text(wrap("- capability: port_scan\n  tool: rustscan"))
    assert wf.steps[0].tool == "rustscan"
    load_text(wrap("- capability: port_scan\n  tool: nope"), check_tools=False)   # structure only


# ── running ────────────────────────────────────────────────────────────────

class FakeExecutor:
    """Stands in for TaskExecutor: scripted outcomes per capability, like the real one it asks the guard first."""

    def __init__(self, findings: ListFindings, script: dict | None = None):
        self.findings, self.script, self.calls = findings, script or {}, []

    async def execute(self, cap, options, engagement, target_type, objective, engagement_id,
                      guard=None, tool_id=None, rationale=""):
        target = str(getattr(engagement, "target", ""))
        if guard is not None:
            refusal = guard.admit(cap, target, options)
            if refusal:
                return TaskResult(task_id="", status="loop_guard", error=refusal)
        self.calls.append({"cap": cap, "options": options, "tool": tool_id, "objective": objective})
        outcome = self.script.get(cap, "success")
        if callable(outcome):
            outcome = outcome(len(self.calls), options)
        if isinstance(outcome, Exception):
            raise outcome
        status, rows = outcome if isinstance(outcome, tuple) else (outcome, [])
        self.findings.rows.extend(rows)
        return TaskResult(task_id="t", status=status, findings=list(rows),
                          error=None if status == "success" else f"{status} detail")


def run(text, script=None, rows=None, *, guard=None, record=None, cancelled=None, check_tools=False):
    wf = load_text(text, check_tools=check_tools)
    view = ListFindings(list(rows or []))
    ex = FakeExecutor(view, script)
    runner = WorkflowRunner(ex, view, engagement=NS(target="app.test"), target_type="domain",
                            engagement_id="eng-1", guard=guard, record=record, is_cancelled=cancelled)
    return asyncio.run(runner.run(wf)), ex


def statuses(result):
    return [(r.path.split(" > ", 1)[-1], r.status) for r in result.records]


def test_then_runs_after_success_and_on_failure_after_failure():
    text = wrap("""
- id: a
  capability: port_scan
  then: [{id: after-ok, capability: http_probe}]
  on_failure: [{id: after-fail, capability: subdomain_enum}]
""")
    ok, ex = run(text)
    assert [c["cap"] for c in ex.calls] == ["port_scan", "http_probe"] and ok.status == "complete"
    failed, ex = run(text, {"port_scan": "tool_error"})
    assert [c["cap"] for c in ex.calls] == ["port_scan", "subdomain_enum"] and failed.status == "partial"


def test_zero_results_counts_as_a_usable_run():
    text = wrap("- id: a\n  capability: port_scan\n  then: [{id: b, capability: http_probe}]")
    result, ex = run(text, {"port_scan": "zero_results"})
    assert [c["cap"] for c in ex.calls] == ["port_scan", "http_probe"]


def test_when_false_runs_else_and_skips_the_step():
    text = wrap("""
- id: a
  capability: http_probe
  when: "any(type='open_port', port=[80])"
  else: [{id: fallback, capability: subdomain_enum}]
""")
    result, ex = run(text)
    assert [c["cap"] for c in ex.calls] == ["subdomain_enum"]
    assert ("a", "skipped") in statuses(result)
    result, ex = run(text, rows=[{"type": "open_port", "port": 80}])
    assert [c["cap"] for c in ex.calls] == ["http_probe"]


def test_a_step_sees_what_an_earlier_step_found():
    text = wrap("""
- id: scan
  capability: port_scan
  then:
    - id: web
      capability: http_probe
      when: "count(type='open_port', port=[80, 443]) >= 1 and steps.scan.ok and steps.scan.findings == 1"
""")
    result, ex = run(text, {"port_scan": ("success", [{"type": "open_port", "port": 443}])})
    assert [c["cap"] for c in ex.calls] == ["port_scan", "http_probe"]


def test_steps_that_have_not_run_read_as_not_ok_instead_of_failing():
    text = wrap("""
- id: first
  capability: port_scan
  when: "steps.later.ran"
- id: later
  capability: http_probe
""")
    result, ex = run(text)
    assert [c["cap"] for c in ex.calls] == ["http_probe"] and result.status == "complete"


def test_a_condition_that_cannot_be_evaluated_skips_the_node_and_marks_the_run_partial():
    text = wrap("- id: a\n  capability: port_scan\n  when: \"'a' < 3\"")
    result, ex = run(text)
    assert ex.calls == [] and result.status == "partial"
    assert result.records[0].status == "error" and "cannot compare" in result.records[0].detail


def test_foreach_runs_once_per_finding_up_to_max_items_and_fills_options():
    text = wrap("""
- foreach: "findings(type='web_host')"
  as: host
  max_items: 2
  do:
    - id: paths
      capability: web_path_discovery
      with: {ports: ["{host.port}"]}
""")
    rows = [{"type": "web_host", "port": p, "target": "app.test"} for p in (80, 443, 8080)]
    result, ex = run(text, rows=rows)
    assert [c["options"] for c in ex.calls] == [{"ports": [80]}, {"ports": [443]}]
    assert any("2 of 3 matches" in r.detail for r in result.records)
    assert result.runs == 2


def test_foreach_with_no_matches_is_a_skipped_note():
    result, ex = run(wrap("""
- foreach: "findings(type='web_host')"
  max_items: 5
  do: [{capability: web_path_discovery}]
"""))
    assert ex.calls == [] and result.records[0].detail == "no matching findings"


def test_a_value_taken_from_a_finding_is_checked_like_a_models_option():
    text = wrap("""
- foreach: "findings(type='web_host')"
  as: host
  max_items: 5
  do:
    - id: paths
      capability: web_path_discovery
      with: {ports: ["{host.port}"]}
      on_failure: [{id: note, capability: subdomain_enum}]
""")
    # shape is checked here (as for a model's options); value cleaning happens later, in the engine's sanitize_options
    rows = [{"type": "web_host", "port": {"x": 1}}, {"type": "web_host", "port": [{"y": 2}]}]
    result, ex = run(text, rows=rows)
    assert [c["cap"] for c in ex.calls] == ["subdomain_enum", "subdomain_enum"]   # the on_failure note, once per refusal
    assert [r.status for r in result.records if r.kind == "step"].count("refused") == 2
    assert result.status == "partial"


def test_a_missing_field_in_a_placeholder_is_a_refused_step_not_a_crash():
    text = wrap("""
- foreach: "findings(type='web_host')"
  as: host
  max_items: 5
  do: [{capability: web_path_discovery, with: {ports: ["{host.nothing}"]}}]
""")
    result, ex = run(text, rows=[{"type": "web_host", "port": 80}])
    assert ex.calls == [] and "refused" in [r.status for r in result.records]


def test_repeat_until_stops_when_the_condition_holds():
    text = wrap("""
- repeat_until: "count(type='vulnerability') >= 1"
  max_rounds: 5
  do: [{id: scan, capability: vuln_scan}]
""")
    found = lambda n, o: ("success", [{"type": "vulnerability"}] if n == 2 else [])
    result, ex = run(text, {"vuln_scan": found})
    assert len(ex.calls) == 2
    assert any("condition met after round 2" in r.detail for r in result.records)


def test_repeat_until_stops_at_max_rounds_and_uses_per_round_values():
    text = wrap("""
- repeat_until: "false"
  max_rounds: 3
  values: [low, medium, high, critical]
  do: [{id: scan, capability: vuln_scan, with: {severity: "{round.value}"}}]
""")
    result, ex = run(text)
    assert [c["options"] for c in ex.calls] == [{"severity": "low"}, {"severity": "medium"}, {"severity": "high"}]
    assert "after 3 rounds" in result.records[-1].detail


def test_repeat_with_fewer_values_than_rounds_stops_when_values_run_out():
    text = wrap("""
- repeat_until: "false"
  max_rounds: 5
  values: [low, high]
  do: [{id: scan, capability: vuln_scan, with: {severity: "{round.value}"}}]
""")
    result, ex = run(text)
    assert len(ex.calls) == 2


def test_identical_work_is_skipped_by_the_loop_guard_not_run_twice():
    text = wrap("""
- repeat_until: "false"
  max_rounds: 3
  do: [{id: scan, capability: vuln_scan}]
""")
    result, ex = run(text, guard=LoopGuard())
    assert len(ex.calls) == 1
    assert [r.status for r in result.records if r.kind == "step"][1:] == ["skipped", "skipped"]
    assert result.runs == 1


def test_the_guards_tool_call_ceiling_stops_the_whole_workflow():
    text = wrap("""
- foreach: "findings(type='web_host')"
  as: host
  max_items: 10
  do: [{capability: web_path_discovery, with: {ports: ["{host.port}"]}}]
""")
    rows = [{"type": "web_host", "port": p} for p in (80, 81, 82, 83)]
    result, ex = run(text, rows=rows, guard=LoopGuard(max_tool_calls=2))
    assert len(ex.calls) == 2 and result.status == "stopped" and "tool-call ceiling" in result.stop_reason


def test_cancelling_stops_before_the_next_step():
    seen = []
    text = wrap("- id: a\n  capability: port_scan\n  then: [{id: b, capability: http_probe}]")
    wf = load_text(text, check_tools=False)
    view = ListFindings()
    ex = FakeExecutor(view)
    original = ex.execute

    async def execute(*a, **k):
        seen.append(1)
        return await original(*a, **k)
    ex.execute = execute   # type: ignore[method-assign]
    runner = WorkflowRunner(ex, view, engagement=NS(target="app.test"), target_type="domain",
                            engagement_id="e", is_cancelled=lambda: bool(seen))
    result = asyncio.run(runner.run(wf))
    assert len(ex.calls) == 1 and result.status == "stopped" and "cancelled" in result.stop_reason


def test_the_runs_never_exceed_the_files_computed_maximum():
    text = wrap("""
- foreach: "findings(type='web_host')"
  as: host
  max_items: 3
  do: [{capability: web_path_discovery, with: {ports: ["{host.port}"]}}]
""")
    wf = load_text(text, check_tools=False)
    assert wf.max_runs == 3
    result, ex = run(text, rows=[{"type": "web_host", "port": p} for p in range(80, 100)])
    assert result.runs == 3


def test_an_exception_in_a_step_is_recorded_and_on_failure_runs():
    text = wrap("- id: a\n  capability: port_scan\n  on_failure: [{id: b, capability: http_probe}]")
    result, ex = run(text, {"port_scan": RuntimeError("boom")})
    assert [c["cap"] for c in ex.calls] == ["port_scan", "http_probe"]   # the failed attempt is a call too
    assert result.records[0].status == "error" and "boom" in result.records[0].detail


def test_the_pin_reaches_the_executor_and_the_objective_is_limited_to_the_step():
    result, ex = run(wrap("- id: a\n  capability: port_scan\n  tool: rustscan"), check_tools=True)
    call = ex.calls[0]
    assert call["tool"] == "rustscan"
    assert call["objective"].capabilities == ["port_scan"] and call["objective"].gate is False


def test_every_record_is_sent_to_the_audit_hook():
    events = []
    text = wrap("- id: a\n  capability: port_scan\n  then: [{id: b, capability: http_probe, when: 'false'}]")
    result, _ = run(text, record=lambda event, **f: events.append((event, f["path"], f["status"])))
    assert [e[0] for e in events] == ["workflow_step"] * len(result.records) == ["workflow_step"] * 2
    assert events[0][2] == "success" and events[1][2] == "skipped"


def test_a_failing_audit_hook_does_not_stop_the_run():
    def boom(event, **fields):
        raise OSError("disk full")
    result, ex = run(wrap("- id: a\n  capability: port_scan"), record=boom)
    assert len(ex.calls) == 1 and result.status == "complete"


def test_render_and_to_dict_summarize_the_run():
    result, _ = run(wrap("- id: a\n  capability: port_scan\n  on_failure: [{capability: http_probe}]"),
                    {"port_scan": ("tool_error", [])})
    text = result.render()
    assert "WORKFLOW w: PARTIAL, 2 capability runs" in text and "[tool_error]" in text
    d = result.to_dict()
    assert d["counts"] == {"tool_error": 1, "ok": 1}


# ── through the real engine ────────────────────────────────────────────────

def test_a_workflow_cannot_run_a_step_against_a_target_outside_the_scope():
    """The runner has no way to pick a target: every step runs against the engagement's, and the
    engine's scope gate refuses it like any other task."""
    from redops.core.event_bus import EventBus
    from redops.core.execution_engine import ExecutionEngine
    from redops.core.planner import Task
    from redops.core.scope_gate import ScopeDefinition, ScopeGate
    from redops.core.task_executor import TaskExecutor

    class Planner:
        def make_task(self, capability, engagement, target_type, **kw):
            return Task(capability=capability.id, target=engagement.target, phase=capability.phase,
                        engagement_id=kw["engagement_id"], options=dict(kw.get("llm_options") or {}))

    class Memory:
        def __init__(self):
            self.runs = []
        def record_capability_run(self, cap, eid, status="success"):
            self.runs.append((cap, status))
        def write_finding(self, f): ...

    class NoTools:
        def resolve(self, *a, **k):
            raise AssertionError("an out-of-scope task must not reach tool resolution")

    EventBus.reset()
    engine = ExecutionEngine(ScopeGate(ScopeDefinition(domains=["app.test"])), NoTools(),
                             EventBus.get_instance(), retry_delay=0)
    memory = Memory()
    executor = TaskExecutor(Planner(), engine, memory)
    text = wrap("""
- id: a
  capability: subdomain_enum
  then: [{id: never, capability: dns_resolution}]
  on_failure: [{id: noted, capability: port_scan, when: "true"}]
""")
    wf = load_text(text, check_tools=False)
    runner = WorkflowRunner(executor, ListFindings(), engagement=NS(target="evil.test"), target_type="domain",
                            engagement_id="eng-1")
    result = asyncio.run(runner.run(wf))
    first = result.records[0]
    assert first.status == "scope_blocked" and result.status == "partial"
    assert ("subdomain_enum", "scope_blocked") in memory.runs
    assert not any(r.capability == "dns_resolution" for r in result.records)   # `then` did not run


# ── the example file, describe and the CLI ─────────────────────────────────

def _example():
    from pathlib import Path
    import redops.workflows
    return Path(redops.workflows.__file__).parent / "examples" / "web-recon.yaml"


def test_the_shipped_example_is_valid_including_its_capabilities():
    from redops.workflows.loader import load_file
    wf = load_file(_example())
    assert wf.id == "web-recon" and wf.max_runs == 15


def test_describe_shows_conditions_loops_and_ceilings():
    from redops.workflows.describe import describe
    from redops.workflows.loader import load_file
    text = describe(load_file(_example()))
    assert "most capability runs it can cause: 15" in text
    assert "for each host in findings(type='web_host') (at most 10)" in text
    assert "[when steps.ports.ok and count(type='service') > 0]" in text
    assert "else:" in text and "on failure:" in text


def test_cli_validate_accepts_a_good_file_and_refuses_a_bad_one(tmp_path):
    from typer.testing import CliRunner
    from redops.main import app
    runner = CliRunner()
    ok = runner.invoke(app, ["workflow", "validate", str(_example())])
    assert ok.exit_code == 0 and "valid, at most 15 capability runs" in ok.output
    broken = tmp_path / "bad.yaml"
    broken.write_text("id: x\nsteps:\n  - capability: nope\n")
    res = runner.invoke(app, ["workflow", "validate", str(broken)])
    assert res.exit_code == 1 and "unknown capability 'nope'" in res.output
