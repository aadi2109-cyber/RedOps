"""The handoff package for one engagement: findings.json, report.md and summary.json in one folder.

One function, ``export_engagement``, builds it for the end of a run, ``redops report`` and the TUI,
so the three can never disagree. Everything is read from what the run already stored (the findings
database, the audit ledger and the ``summary.json`` written at the end of the run); nothing is
re-run and nothing is sent to a target.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Iterator

from redops.reporting.report import JsonReporter, MarkdownReporter, ReportBuilder

FINDINGS_FILE = "findings.json"
REPORT_FILE = "report.md"
SUMMARY_FILE = "summary.json"
_OK_STATUSES = ("success", "zero_results")


_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def package_dir(settings, engagement_id: str) -> Path:
    """<reports_dir>/<engagement-id>. The id becomes a folder name, so anything that could leave it is refused."""
    if not _SAFE_ID.fullmatch(engagement_id or "") or ".." in engagement_id:
        raise ValueError(f"not a valid engagement id: {engagement_id!r}")
    return Path(getattr(settings, "reports_dir", "engagements")) / engagement_id


def _ledger_records(path: Path, engagement_id: str) -> Iterator[dict]:
    if not path.exists():
        return
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if engagement_id not in line:  # cheap filter before parsing
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict) and rec.get("engagement_id") == engagement_id:
                yield rec


def run_facts(engagement_id: str, ledger_path: Path) -> dict[str, Any]:
    """Scope, gate decisions, per-run coverage and the options of every operation, from the ledger."""
    facts: dict[str, Any] = {"preflight": None, "llm_enabled": None, "gates": [], "coverage": [], "operations": {}}
    for rec in _ledger_records(ledger_path, engagement_id):
        kind = rec.get("event")
        if kind == "engagement_preflight":
            facts["preflight"] = rec
        elif kind == "llm_mode":
            facts["llm_enabled"] = bool(rec.get("llm_enabled", True))
        elif kind in ("OperatorApproved", "OperatorDeclined"):
            facts["gates"].append({"phase": rec.get("phase"), "decision": rec.get("decision"),
                                   "actor": rec.get("actor"), "at": rec.get("timestamp")})
        elif kind == "operation_started":
            facts["operations"][rec.get("operation_id", "")] = {
                "tool": rec.get("tool"), "capability": rec.get("capability"),
                "target": rec.get("target"), "options": rec.get("options") or {}}
        elif kind == "tool_operation":
            status = str(rec.get("status", ""))
            outcome = rec.get("outcome") or status
            facts["coverage"].append({
                "capability": rec.get("capability"), "tool": rec.get("tool"), "target": rec.get("target"),
                "status": status,
                "result": {"outcome": outcome, "attempted": rec.get("attempted", 0),
                           "completed": max(0, int(rec.get("attempted", 0) or 0) - int(rec.get("failed", 0) or 0)
                                            - int(rec.get("skipped", 0) or 0)),
                           "failed": rec.get("failed", 0), "skipped": rec.get("skipped", 0),
                           "complete": status in _OK_STATUSES,
                           "errors": [{"message": rec["error"]}] if rec.get("error") else []},
            })
    # An operator question is not a result: drop it when the same capability and tool ran again afterwards.
    cov = facts["coverage"]
    facts["coverage"] = [c for i, c in enumerate(cov)
                          if not (c["status"] == "awaiting_operator"
                                  and any(d["capability"] == c["capability"] and d["tool"] == c["tool"]
                                          for d in cov[i + 1:]))]
    return facts


def _scope_from_preflight(pre: dict | None) -> dict[str, Any]:
    if not pre:
        return {}
    scope = dict((pre.get("plan") or {}).get("scope") or {})
    scope["opsec_level"] = (pre.get("plan") or {}).get("opsec_level", "")
    scope["confirmed_by"] = pre.get("confirmed_by", "")
    return scope


def _engagement(engagement, summary: dict, pre: dict | None, engagement_id: str):
    plan = (pre or {}).get("plan") or {}
    def pick(attr: str, key: str, fallback=""):
        return summary.get(key) or getattr(engagement, attr, None) or fallback
    return SimpleNamespace(
        engagement_id=engagement_id,
        target=pick("target", "target", (pre or {}).get("target", "")),
        target_type=pick("target_type", "target_type", plan.get("target_type", "domain")),
        runbook_id=pick("runbook_id", "runbook", (pre or {}).get("runbook", "")),
        goal_description=pick("goal_description", "goal"),
        started_at=summary.get("started_at"), completed_at=summary.get("completed_at"))


def load_summary(out_dir: Path) -> dict[str, Any]:
    try:
        return json.loads((out_dir / SUMMARY_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _run_block(summary: dict, llm_enabled: bool | None) -> dict[str, Any]:
    if not summary:
        return {} if llm_enabled is None else {"llm_enabled": llm_enabled}
    from redops.operator_view import verdict
    outcome, reasons = verdict(summary, None)
    saved = summary.get("verdict_reasons")
    if saved is None:
        saved = reasons
    specific = [r for r in saved if not r.startswith("engagement ")]
    saved = specific or saved
    return {"status": summary.get("status", ""), "verdict": summary.get("verdict") or outcome,
            "reasons": saved,
            "llm_enabled": summary.get("llm_enabled", llm_enabled if llm_enabled is not None else True),
            "failed_objectives": list(summary.get("failed_objectives") or []),
            "unrun_capabilities": list(summary.get("unrun_capabilities") or [])}


def build_report(engagement_id: str, settings, *, summary: dict | None = None, engagement=None,
                 findings: list | None = None, tool_inventory: dict | None = None,
                 coverage: list | None = None, audit: dict | None = None,
                 out_dir: Path | None = None, state=None):
    """The ``EngagementReport`` for ``engagement_id``, plus the run summary to store with it.

    Pass what a finished run still has in memory (``summary``, ``coverage``, ``audit`` ...) or
    nothing at all to rebuild it from the database, the ledger and summary.json.
    """
    out = Path(out_dir) if out_dir else package_dir(settings, engagement_id)
    ledger_path = Path(getattr(settings, "operator_log_path", "operator.log.jsonl"))
    facts = run_facts(engagement_id, ledger_path)

    base = dict(summary) if summary else load_summary(out)
    if summary:  # a fresh run: add the context a later rebuild needs, and the verdict as the operator saw it
        from redops.operator_view import verdict
        outcome, reasons = verdict(summary, state)
        base.update(verdict=outcome, verdict_reasons=reasons)
        for key, attr in (("target", "target"), ("target_type", "target_type"), ("runbook", "runbook_id"),
                          ("goal", "goal_description")):
            if engagement is not None and getattr(engagement, attr, None):
                base[key] = getattr(engagement, attr)
        base.setdefault("completed_at", datetime.now(timezone.utc).isoformat())
        if summary.get("duration_seconds") is not None and "started_at" not in base:
            try:
                base["started_at"] = (datetime.fromisoformat(base["completed_at"])
                                      - timedelta(seconds=float(summary["duration_seconds"]))).isoformat()
            except (TypeError, ValueError):
                pass

    if findings is None:
        from redops.core.memory_manager import MemoryManager
        from redops.persistence import KERNEL, store_path
        memory = MemoryManager(store_path(settings, KERNEL))
        try:
            findings = memory.get_findings(engagement_id=engagement_id)
        finally:
            close = getattr(memory, "close", None)
            if close:
                close()
    if audit is None:
        from redops.kernel.ledger import verify_ledger
        audit = {"verification": verify_ledger(ledger_path).to_dict()} if ledger_path.exists() else {}

    report = ReportBuilder().build(
        _engagement(engagement, base, facts["preflight"], engagement_id), findings,
        tool_inventory=tool_inventory, coverage=coverage if coverage is not None else facts["coverage"],
        audit=audit, run=_run_block(base, facts["llm_enabled"]),
        scope=_scope_from_preflight(facts["preflight"]), gates=facts["gates"], operations=facts["operations"])
    return report, base


def export_engagement(engagement_id: str, settings, *, out_dir: Path | None = None, **kwargs) -> dict[str, Any]:
    """Write findings.json, report.md and summary.json for ``engagement_id`` and return their paths.

    Keyword arguments are those of ``build_report``.
    """
    out = Path(out_dir) if out_dir else package_dir(settings, engagement_id)
    report, base = build_report(engagement_id, settings, out_dir=out, **kwargs)
    out.mkdir(parents=True, exist_ok=True)
    JsonReporter().write(report, out / FINDINGS_FILE)
    MarkdownReporter().write(report, out / REPORT_FILE)
    if base:
        (out / SUMMARY_FILE).write_text(json.dumps(base, indent=2, default=str), encoding="utf-8")
    return {"dir": str(out), "report": str(out / REPORT_FILE), "findings": str(out / FINDINGS_FILE),
            "summary": str(out / SUMMARY_FILE) if base else "",
            "issues": len(report.issues), "surface": len(report.surface), "total": len(report.findings)}
