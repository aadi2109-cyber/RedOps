"""
suggestions.py — findings the model suggests, and the evidence they must carry.

A tool-confirmed finding comes from a run the engine recorded. A suggestion is the model's own claim, so it is
accepted only with its reasons: it must cite the ids of 1 to 5 findings the tools produced in this engagement (the
``#id`` shown beside each line of KNOWN FACTS), say why it is valid, and claim no more severity than the findings
it cites. It is stored in the findings list, flagged ``model_suggestion`` and *unconfirmed*: it is never promoted
by the lifecycle (it has no producing tool to corroborate with), reports mark it as the model's claim and list what
it cites, and the audit ledger records every one accepted or refused.

Pure functions over the findings the caller read from the store: no model, no database.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable

from redops.kernel.facts import sanitize_untrusted

SUGGESTION_TYPE = "model_suggestion"
SEVERITIES = ("info", "low", "medium", "high", "critical")
MAX_EVIDENCE = 5
MAX_TITLE = 120
MIN_REASON = 15
MAX_REASON = 600
MAX_PER_OBJECTIVE = 5
MAX_PER_ENGAGEMENT = 20
REF_MIN = 8                       # characters of a finding id the model may cite, as shown beside each fact

_REF = re.compile(r"^#?([0-9a-fA-F-]{8,36})$")
_KEYS = {"title", "severity", "reason", "evidence"}


class SuggestionError(ValueError):
    """The suggestion is refused. The message is shown to the model, so it says what to change."""


@dataclass(frozen=True)
class Suggestion:
    title: str
    severity: str
    reason: str
    cited: tuple[str, ...]            # full ids of the findings it rests on


def is_suggestion(finding: Any) -> bool:
    return (getattr(finding, "type", "") or "") == SUGGESTION_TYPE


def _fid(finding: Any) -> str:
    return str(getattr(finding, "finding_id", "") or "")


def _rank(severity: Any) -> int:
    s = str(severity or "info").strip().lower()
    return SEVERITIES.index(s) if s in SEVERITIES else 0


def ref_of(finding_id: str) -> str:
    """The short id shown to the model (and in reports) for a finding."""
    return (finding_id or "")[:REF_MIN]


def validate(raw: Any, findings: Iterable, *, accepted_here: int = 0) -> tuple[Suggestion, list]:
    """Check ``raw`` (the model's suggest_finding value) against ``findings`` (this engagement's, from the store).
    Returns the suggestion and the cited findings, or raises SuggestionError saying why not."""
    findings = list(findings)
    if not isinstance(raw, dict):
        raise SuggestionError('"suggest_finding" must be an object with title, severity, reason and evidence')
    extra = set(raw) - _KEYS
    if extra:
        raise SuggestionError(f"unknown keys {sorted(extra)} (allowed: {sorted(_KEYS)})")
    if accepted_here >= MAX_PER_OBJECTIVE:
        raise SuggestionError(f"at most {MAX_PER_OBJECTIVE} suggestions per objective; continue with the tools or finish")
    if sum(1 for f in findings if is_suggestion(f)) >= MAX_PER_ENGAGEMENT:
        raise SuggestionError(f"this engagement already holds {MAX_PER_ENGAGEMENT} model suggestions")

    title = raw.get("title")
    if not isinstance(title, str) or not title.strip():
        raise SuggestionError('"title" needs text')
    if len(title) > MAX_TITLE:
        raise SuggestionError(f'"title" is {len(title)} characters; the limit is {MAX_TITLE}')
    reason = raw.get("reason")
    if not isinstance(reason, str) or len(reason.strip()) < MIN_REASON:
        raise SuggestionError(f'"reason" must say why the finding is valid (at least {MIN_REASON} characters)')
    if len(reason) > MAX_REASON:
        raise SuggestionError(f'"reason" is {len(reason)} characters; the limit is {MAX_REASON}')
    severity = str(raw.get("severity", "")).strip().lower()
    if severity not in SEVERITIES:
        raise SuggestionError(f'"severity" must be one of {", ".join(SEVERITIES)}')

    refs = raw.get("evidence")
    if not isinstance(refs, list) or not refs:
        raise SuggestionError('"evidence" is required: the ids (as shown after # in KNOWN FACTS) of the findings it rests on')
    if len(refs) > MAX_EVIDENCE or not all(isinstance(r, str) for r in refs):
        raise SuggestionError(f'"evidence" is a list of 1 to {MAX_EVIDENCE} finding ids')
    tool_findings = [f for f in findings if not is_suggestion(f) and _fid(f)]
    cited: list = []
    for ref in refs:
        m = _REF.match(ref.strip())
        if not m:
            raise SuggestionError(f"{sanitize_untrusted(ref, 40)!r} is not a finding id (use the id after # in KNOWN FACTS)")
        want = m.group(1).lower()
        hits = [f for f in tool_findings if _fid(f).lower().startswith(want)]
        if not hits:
            raise SuggestionError(f"{sanitize_untrusted(ref, 40)!r} is not a finding of this engagement that a tool produced")
        if len(hits) > 1:
            raise SuggestionError(f"{sanitize_untrusted(ref, 40)!r} matches more than one finding; give more of the id")
        if hits[0] not in cited:
            cited.append(hits[0])
    ceiling = max(_rank(getattr(f, "severity", "info")) for f in cited)
    if _rank(severity) > ceiling:
        raise SuggestionError(f"severity {severity} is higher than any finding it cites ({SEVERITIES[ceiling]}); "
                              "cite the finding that supports it, or lower the severity")
    clean_title = sanitize_untrusted(title.strip(), MAX_TITLE)
    ids = tuple(f.finding_id for f in cited)
    for f in findings:
        if is_suggestion(f) and str(getattr(f, "title", "")).lower() == clean_title.lower() \
                and set((getattr(f, "evidence", {}) or {}).get("cited", ())) == set(ids):
            raise SuggestionError("this suggestion is already recorded")
    return Suggestion(clean_title, severity, sanitize_untrusted(reason.strip(), MAX_REASON), ids), cited


def build_finding(s: Suggestion, cited: list, engagement_id: str, model: str = ""):
    """The Finding to store: flagged, unconfirmed, citing the evidence records of what it rests on."""
    from redops.models.finding import Finding

    first = cited[0]
    return Finding(
        engagement_id=engagement_id, phase=str(getattr(first, "phase", "") or "analysis"), title=s.title,
        severity=s.severity, description=s.reason, type=SUGGESTION_TYPE,
        target=str(getattr(first, "target", "") or ""),
        evidence={
            "needs_confirmation": True, "confidence": "MODEL", "model_suggested": True, "cited": list(s.cited),
            "cited_evidence": {f.finding_id: getattr(f, "evidence_hash", "") or "" for f in cited},
        },
        evidence_text="cites " + ", ".join(ref_of(i) for i in s.cited),
        confidence_source="llm", llm_model=model or None, llm_reasoning=s.reason,
        parent_finding_id=s.cited[0], producing_module="model_suggestion",
    )
