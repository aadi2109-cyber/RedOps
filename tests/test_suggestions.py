"""Step 9c of the extensibility plan: findings the model suggests must cite evidence and say why.

A suggestion is stored in the findings list, flagged ``model_suggestion`` and unconfirmed: it cites 1 to 5 findings
a tool produced in this engagement (the ``#id`` shown in KNOWN FACTS), gives a reason, claims no more severity than
the findings it cites, is never promoted by the lifecycle, and is marked as the model's claim in the report.
"""
from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace as NS
from unittest.mock import MagicMock

import pytest

from redops.core import suggestions
from redops.core.suggestions import SuggestionError, validate
from redops.kernel.facts import FactStore
from redops.reporting.report import MarkdownReporter, ReportBuilder, finding_dict
from tests.test_agent_feedback import _scripted
from tests.test_cyber_agent import _make_agent

PORT = "11111111-aaaa-4bbb-8ccc-000000000001"
FORM = "22222222-aaaa-4bbb-8ccc-000000000002"
VULN = "33333333-aaaa-4bbb-8ccc-000000000003"


def f(fid, ftype="web_form", severity="info", **kw):
    base = dict(finding_id=fid, type=ftype, severity=severity, target="app.test", phase="scanning", title=ftype,
                evidence={}, evidence_hash="h-" + fid[:4])
    return NS(**{**base, **kw})


FINDINGS = [f(PORT, "open_port"), f(FORM, "web_form"), f(VULN, "vulnerability", "medium", title="Verbose SQL error")]


def good(**kw):
    raw = {"title": "Login form injectable", "severity": "medium",
           "reason": "The form reflects a database error when a quote is sent", "evidence": ["#33333333", FORM[:8]]}
    return {**raw, **kw}


# ── the checks ─────────────────────────────────────────────────────────────

def test_a_cited_suggestion_is_accepted_and_resolved_to_full_ids():
    s, cited = validate(good(), FINDINGS)
    assert s.cited == (VULN, FORM) and s.severity == "medium" and [c.finding_id for c in cited] == [VULN, FORM]


@pytest.mark.parametrize("change, message", [
    ({"evidence": []}, "evidence. is required"),
    ({"evidence": None}, "evidence. is required"),
    ({"evidence": ["99999999"]}, "not a finding of this engagement that a tool produced"),
    ({"evidence": ["not-an-id"]}, "not a finding id"),
    ({"evidence": [5]}, "list of 1 to 5"),
    ({"evidence": ["#33333333"] * 6}, "list of 1 to 5"),
    ({"evidence": ["#1"]}, "not a finding id"),
    ({"severity": "high"}, "higher than any finding it cites"),
    ({"severity": "urgent"}, "severity. must be one of"),
    ({"reason": "bad"}, "must say why"),
    ({"reason": "x" * 601}, "limit is 600"),
    ({"title": ""}, "title. needs text"),
    ({"title": "t" * 121}, "limit is 120"),
    ({"extra": 1}, "unknown keys"),
])
def test_a_suggestion_without_support_is_refused_with_the_reason(change, message):
    with pytest.raises(SuggestionError, match=message):
        validate(good(**change), FINDINGS)


def test_it_may_not_be_cited_from_a_model_suggestion_or_an_ambiguous_prefix():
    earlier = f("44444444-aaaa-4bbb-8ccc-000000000004", "model_suggestion", "medium", title="Login form injectable",
                evidence={"cited": [VULN, FORM]})
    with pytest.raises(SuggestionError, match="not a finding of this engagement that a tool produced"):
        validate(good(evidence=["44444444"]), FINDINGS + [earlier])
    twin = f("33333333-bbbb-4bbb-8ccc-000000000009", "vulnerability", "medium")
    with pytest.raises(SuggestionError, match="more than one finding"):
        validate(good(evidence=["33333333"]), FINDINGS + [twin])
    assert validate(good(evidence=["33333333-aaaa"]), FINDINGS + [twin])[0].cited == (VULN,)


def test_the_same_suggestion_is_not_recorded_twice_and_the_caps_hold():
    earlier = f("44444444-aaaa-4bbb-8ccc-000000000004", "model_suggestion", "medium", title="login FORM injectable",
                evidence={"cited": [FORM, VULN]})
    with pytest.raises(SuggestionError, match="already recorded"):
        validate(good(), FINDINGS + [earlier])
    with pytest.raises(SuggestionError, match="per objective"):
        validate(good(), FINDINGS, accepted_here=5)
    many = [f(f"5{i:07d}-aaaa-4bbb-8ccc-000000000000", "model_suggestion", title=f"s{i}") for i in range(20)]
    with pytest.raises(SuggestionError, match="already holds 20"):
        validate(good(), FINDINGS + many)


def test_hidden_characters_are_stripped_from_the_text_the_model_wrote():
    s, _ = validate(good(title="Lo\u200bgin\U000e0041 form"), FINDINGS)
    assert s.title == "Login form"


def test_the_stored_finding_is_flagged_unconfirmed_and_cites_its_evidence_records():
    s, cited = validate(good(), FINDINGS)
    fnd = suggestions.build_finding(s, cited, "e1", model="m1")
    assert fnd.type == "model_suggestion" and fnd.confidence_source == "llm" and fnd.llm_model == "m1"
    assert fnd.evidence["needs_confirmation"] and fnd.evidence["model_suggested"]
    assert fnd.evidence["cited"] == [VULN, FORM] and fnd.evidence["cited_evidence"][FORM] == "h-2222"
    assert fnd.parent_finding_id == VULN and fnd.producing_tool == "" and fnd.llm_reasoning == s.reason


# ── what the model sees ────────────────────────────────────────────────────

def store_with(rows):
    store = FactStore(":memory:")
    for fid, ftype, target in rows:
        store.write_finding({"id": fid, "finding_id": fid, "type": ftype, "target": target, "phase": "scanning",
                             "engagement_id": "e", "evidence": {}})
    return store


def test_each_line_shows_the_short_id_of_its_newest_finding_only_when_asked():
    store = store_with([(PORT, "web_path", "http://t/a"), (FORM, "web_path", "http://t/a"), (VULN, "web_path", "http://t/b")])
    plain = store.get_planning_context(engagement_id="e").text
    assert "#" not in plain.split("ATTACK SURFACE")[1]
    shown = store.get_planning_context(engagement_id="e", finding_refs=True).text
    assert "http://t/a (x2) #22222222" in shown and "http://t/b #33333333" in shown


def test_a_model_suggestion_is_listed_but_cannot_be_cited():
    store = store_with([(PORT, "web_path", "http://t/a"), (FORM, "model_suggestion", "http://t/a")])
    text = store.get_planning_context(engagement_id="e", finding_refs=True).text
    assert "[model_suggestion]" in text and "#11111111" in text and "#22222222" not in text


# ── the agent ──────────────────────────────────────────────────────────────

def make(replies, findings=FINDINGS, **settings):
    router, provider = _scripted(replies)
    agent, _, memory = _make_agent(router)
    memory.get_findings.return_value = list(findings)
    agent._settings = NS(**settings)
    events = []
    agent._audit_emit = lambda event, **kw: events.append((event, kw))        # type: ignore[method-assign]
    return agent, provider, memory, events


def run(agent):
    obj = MagicMock(id="o", description="d", done_when="x", capabilities=[])
    return asyncio.run(agent.run_objective(obj, MagicMock(), "e1", "app.test", "domain", "goal"))


def say(**kw):
    return json.dumps({"suggest_finding": good(**kw)})


DONE = '{"done": true, "summary": "s"}'


def test_an_accepted_suggestion_is_stored_audited_and_does_not_end_the_objective():
    agent, provider, memory, events = make([say(), DONE])
    report = run(agent)
    memory.write_finding.assert_called_once()
    stored = memory.write_finding.call_args.args[0]
    assert stored.type == "model_suggestion" and stored.engagement_id == "e1"
    assert [e for e, _ in events] == ["finding_suggested"] and events[0][1]["cited"] == [VULN, FORM]
    second = provider.complete.call_args_list[1].args[0]
    assert "Suggestion recorded as #" in second and "unconfirmed" in second
    assert provider.complete.call_count == 2 and report.tool_calls == []


def test_a_refused_suggestion_tells_the_model_why_and_is_audited():
    agent, provider, memory, events = make([say(evidence=["99999999"]), DONE])
    run(agent)
    memory.write_finding.assert_not_called()
    assert "was not recorded" in provider.complete.call_args_list[1].args[0]
    assert "not a finding of this engagement that a tool produced" in provider.complete.call_args_list[1].args[0]
    assert [e for e, _ in events] == ["finding_suggestion_rejected"]


def test_three_refused_suggestions_in_a_row_end_the_objective_like_any_bad_reply():
    agent, provider, memory, _ = make([say(evidence=[])] * 5)
    run(agent)
    assert provider.complete.call_count == 3 and memory.write_finding.call_count == 0


def test_the_prompt_explains_the_option_and_the_context_carries_ids_when_enabled():
    agent, provider, memory, _ = make([DONE])
    run(agent)
    assert '"suggest_finding"' in provider.complete.call_args_list[0].args[0]
    assert memory.get_planning_context.call_args.kwargs["finding_refs"] is True


def test_when_switched_off_the_option_is_hidden_and_a_reply_is_refused():
    agent, provider, memory, _ = make([say(), DONE], model_findings_enabled=False)
    run(agent)
    assert '"suggest_finding"' not in provider.complete.call_args_list[0].args[0]
    assert "finding_refs" not in memory.get_planning_context.call_args.kwargs
    memory.write_finding.assert_not_called()
    assert "not enabled" in provider.complete.call_args_list[1].args[0]


@pytest.mark.parametrize("reply", ['{"suggest_finding": "a string"}', '{"suggest_finding": {}}',
                                   '{"suggest_finding": {"title": "t"}, "tool": "port_scan"}',
                                   '{"suggest_finding": {"title": "t"}, "use": "x"}'])
def test_the_reply_must_be_one_object_and_only_one_kind(reply):
    agent, _, _, _ = make([])
    choice, why = agent._parse_choice_checked(reply)
    assert choice is None and why


def test_it_works_inside_a_narrow_job_too():
    agent, provider, memory, _ = make([say(), DONE])
    spec = NS(id="j", objective="o", done_when="d", capabilities=["web_vuln_scan"], knowledge=[], max_iterations=4,
              max_tool_calls=3)
    asyncio.run(agent.run_narrow(spec, MagicMock(), "e1", "app.test", "domain", "goal"))
    memory.write_finding.assert_called_once()


# ── never promoted, marked in the report ───────────────────────────────────

def test_the_lifecycle_never_promotes_a_suggestion():
    from redops.core.finding_lifecycle import FindingLifecycle
    from redops.core.event_bus import EventBus

    store = FactStore(":memory:")
    s, cited = validate(good(), FINDINGS)
    fnd = suggestions.build_finding(s, cited, "e1")
    store.write_finding(fnd)
    FindingLifecycle(EventBus(), store)._evaluate_promotions(store.get_finding(fnd.finding_id))
    assert store.get_finding(fnd.finding_id).state == "observed"


def test_the_report_marks_the_model_claim_lists_what_it_cites_and_counts_it_apart():
    s, cited = validate(good(), FINDINGS)
    sugg = suggestions.build_finding(s, cited, "e1")
    row = NS(**{**vars(sugg), "evidence_id": "", "evidence_hash": "", "cvss_score": 0.0, "operation_id": "",
                "port": None, "path": None})
    eng = NS(engagement_id="e1", target="app.test", target_type="domain", runbook_id="web-surface",
             goal_description="g", started_at=None, completed_at=None)
    tool = f(VULN, "vulnerability", "medium", title="Verbose SQL error", state="observed", cvss_score=0.0,
             description="", producing_tool="nuclei", operation_id="", evidence_id="", port=None, path=None)
    report = ReportBuilder().build(eng, [row, tool])
    text = MarkdownReporter().render(report)
    assert "Suggested by the model, not confirmed" in text and f"`[{VULN[:8]}]`" in text
    assert "1 suggested by the model, not confirmed" in text and "1 reported by the tool" in text
    issues = report.issues
    assert issues[0].producing_tool == "nuclei" and issues[1].model_suggested     # confirmed ones come first
    d = finding_dict(issues[1])
    assert d["model_suggested"] and d["confirmed"] is False and d["cited"] == [VULN, FORM]
    assert "Found by" not in text.split("Login form injectable")[1].split("###")[0]
