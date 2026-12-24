"""
operator_view.py — one structured view of a running engagement, shared by CLI and TUI.

``EngagementState`` subscribes to the event bus and folds the structured event payloads
into a snapshot: per-task state, partial failures, cancellations, approvals, budget and
audit health. It has no UI dependency, so the same code feeds the CLI lines, the TUI
Status tab and the tests.

``classify`` gives every task status one distinct label and kind, so success, zero
findings, partial, failed, timed out and cancelled never blur together, and
``verdict`` refuses to call a run "complete" when any of it was partial, failed,
cancelled, blocked, unaudited or budget-halted.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone

from redops.core.events import (
    AUDIT_DEGRADED, AUDIT_RECOVERED, BUDGET_HALTED, BUDGET_WARNING, CAPTURE_SILENT, GATE_REQUIRED,
    LLM_COMPLETED, OPERATOR_ABORTED, OPERATOR_ANSWERED, OPERATOR_APPROVED, OPERATOR_DECLINED,
    TASK_COMPLETED, TASK_FAILED, TASK_STARTED,
)

# status -> (label, kind). kind groups statuses for coloring and for the verdict.
_STATUS: dict[str, tuple[str, str]] = {
    "success": ("success", "ok"),
    "zero_results": ("success, zero findings", "ok"),
    "partial": ("PARTIAL coverage", "partial"),
    "tool_error": ("FAILED", "failed"),
    "parse_error": ("FAILED (unparseable output)", "failed"),
    "timeout": ("TIMED OUT", "timed_out"),
    "cancelled": ("CANCELLED", "cancelled"),
    "scope_blocked": ("blocked: out of scope", "blocked"),
    "opsec_blocked": ("blocked: opsec", "blocked"),
    "prereq_blocked": ("blocked: prerequisite missing", "blocked"),
    "gate_blocked": ("blocked: awaiting/declined approval", "blocked"),
    "audit_blocked": ("blocked: audit unavailable", "blocked"),
    "invalid_task": ("rejected: invalid task", "blocked"),
    "capability_unavailable": ("unavailable: no tool installed", "failed"),
    "loop_guard": ("skipped: duplicate/limit", "blocked"),
    "operator_skipped": ("SKIPPED by operator", "skipped"),
    "operator_unavailable": ("blocked: no operator to answer", "blocked"),
}
OK_KINDS = {"ok"}


def classify(status: str) -> tuple[str, str]:
    """(label, kind) for a task status. Unknown statuses are shown, never hidden."""
    return _STATUS.get(status, (f"UNKNOWN status {status!r}", "failed"))


@dataclass
class TaskView:
    task_id: str
    capability: str = ""
    target: str = ""
    status: str = "running"
    label: str = "running"
    kind: str = "running"
    outcome: str | None = None
    attempted: int | None = None
    failed: int | None = None
    findings: int = 0
    reason: str = ""
    started_at: str = ""
    finished_at: str = ""

    def to_dict(self) -> dict:
        return dict(self.__dict__)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class EngagementState:
    engagement_id: str = ""
    _tasks: dict[str, TaskView] = field(default_factory=dict)
    _approvals: list[dict] = field(default_factory=list)
    _pending_gates: dict[str, dict] = field(default_factory=dict)
    _questions: dict[str, dict] = field(default_factory=dict)     # question_id -> question
    _answers: list[dict] = field(default_factory=list)
    _budget: dict = field(default_factory=lambda: {"spent_usd": 0.0, "warned": False, "halted": False,
                                                   "halt_reason": "", "calls": 0})
    _audit: dict = field(default_factory=lambda: {"state": "ok", "detail": ""})
    _cancel_requested: str = ""
    _cancel: object = None
    _lock: threading.RLock = field(default_factory=threading.RLock)

    # ── wiring ──────────────────────────────────────────────────────────────
    def attach(self, event_bus) -> None:
        for t in (TASK_STARTED, TASK_COMPLETED, TASK_FAILED, GATE_REQUIRED, OPERATOR_APPROVED,
                  OPERATOR_DECLINED, OPERATOR_ABORTED, BUDGET_WARNING, BUDGET_HALTED, LLM_COMPLETED,
                  AUDIT_DEGRADED, AUDIT_RECOVERED, CAPTURE_SILENT, OPERATOR_ANSWERED):
            event_bus.subscribe(t, self.on_event)

    def bind_cancel(self, callback) -> None:
        """``callback(reason)`` stops running work (the runtime binds the engine and loop)."""
        self._cancel = callback

    def request_cancel(self, reason: str = "operator") -> bool:
        """Ask the engagement to stop. Safe from any thread. False if nothing can be cancelled."""
        with self._lock:
            self._cancel_requested = reason
        if self._cancel is None:
            return False
        self._cancel(reason)
        return True

    # ── folding events ──────────────────────────────────────────────────────
    def on_event(self, event) -> None:
        if self.engagement_id and event.engagement_id not in ("", self.engagement_id):
            return
        p = event.payload or {}
        with self._lock:
            t = event.type
            if t == TASK_STARTED:
                tv = self._tasks.setdefault(str(p.get("task_id")), TaskView(str(p.get("task_id"))))
                tv.capability, tv.target = p.get("capability", ""), p.get("target", "")
                tv.started_at = tv.started_at or _now()
            elif t in (TASK_COMPLETED, TASK_FAILED):
                tv = self._tasks.setdefault(str(p.get("task_id")), TaskView(str(p.get("task_id"))))
                status = str(p.get("status") or ("zero_results" if t == TASK_COMPLETED else "tool_error"))
                tv.capability = p.get("capability") or tv.capability
                tv.target = p.get("target") or tv.target
                tv.status = status
                tv.label, tv.kind = classify(status)
                tv.outcome = p.get("outcome")
                tv.attempted, tv.failed = p.get("attempted"), p.get("failed")
                tv.findings = int(p.get("finding_count") or 0)
                tv.reason = str(p.get("reason") or "")
                tv.finished_at = _now()
            elif t == GATE_REQUIRED:
                self._pending_gates[str(p.get("phase"))] = {
                    "phase": p.get("phase"), "capability": p.get("capability"),
                    "task_id": p.get("task_id"), "reason": p.get("reason", "")}
            elif t in (OPERATOR_APPROVED, OPERATOR_DECLINED):
                self._pending_gates.pop(str(p.get("phase")), None)
                self._approvals.append({
                    "phase": p.get("phase"), "decision": p.get("decision") or (
                        "approved" if t == OPERATOR_APPROVED else "declined"),
                    "actor": p.get("actor", "operator"), "task_ids": p.get("task_ids", []),
                    "capabilities": p.get("capabilities", []), "at": _now()})
            elif t == CAPTURE_SILENT:
                qid = str(p.get("question_id", ""))
                # A synchronous answer (CLI prompt) can arrive before this event does.
                if qid and not any(a["question_id"] == qid for a in self._answers):
                    self._questions[qid] = dict(p)
            elif t == OPERATOR_ANSWERED:
                qid = str(p.get("question_id", ""))
                self._questions.pop(qid, None)
                self._answers.append({"question_id": qid, "choice": p.get("choice"),
                                      "value": p.get("value", ""), "actor": p.get("actor", "operator"),
                                      "reason": p.get("reason", ""), "capability": p.get("capability", ""),
                                      "automatic": bool(p.get("automatic")), "at": _now()})
            elif t == OPERATOR_ABORTED:
                self._cancel_requested = self._cancel_requested or "operator abort"
            elif t == LLM_COMPLETED:
                self._budget["calls"] += 1
                self._budget["spent_usd"] = round(
                    self._budget["spent_usd"] + float(p.get("estimated_cost_usd") or 0.0), 6)
            elif t in (BUDGET_WARNING, BUDGET_HALTED):
                self._budget.update({k: p[k] for k in ("spent_usd", "warn_at_usd", "halt_at_usd",
                                                       "remaining_usd", "refused_calls") if k in p})
                self._budget["warned"] = True
                if t == BUDGET_HALTED:
                    self._budget["halted"] = True
                    self._budget["halt_reason"] = p.get("reason") or p.get("halt_reason", "")
            elif t == AUDIT_DEGRADED:
                self._audit = {"state": "degraded", "detail": str(
                    p.get("last_error") or p.get("what") or "audit writes failing")}
            elif t == AUDIT_RECOVERED:
                self._audit = {"state": "ok", "detail": ""}

    # ── reading ─────────────────────────────────────────────────────────────
    def tasks(self) -> list[TaskView]:
        with self._lock:
            return list(self._tasks.values())

    def _superseded(self, t: TaskView) -> bool:
        """A task blocked while a gate was pending that later re-ran (same capability and target,
        started later) and reached a non-blocked state. A blocked task with no later re-run
        (declined or never approved) is not superseded and still counts."""
        if t.kind != "blocked":
            return False
        order = list(self._tasks.values())
        i = order.index(t)
        return any(o.capability == t.capability and o.target == t.target and o.kind != "blocked"
                   for o in order[i + 1:])

    def snapshot(self) -> dict:
        with self._lock:
            tasks = [t.to_dict() for t in self._tasks.values()]
            counts: dict[str, int] = {}
            for t in self._tasks.values():
                if self._superseded(t):
                    continue
                counts[t.kind] = counts.get(t.kind, 0) + 1
            return {
                "engagement_id": self.engagement_id, "tasks": tasks, "counts": counts,
                "running": [t["task_id"] for t in tasks if t["kind"] == "running"],
                "pending_gates": list(self._pending_gates.values()),
                "approvals": list(self._approvals),
                "pending_questions": list(self._questions.values()),
                "answers": list(self._answers),
                "budget": dict(self._budget), "audit": dict(self._audit),
                "cancel_requested": self._cancel_requested,
            }

    def summary_lines(self) -> list[str]:
        s = self.snapshot()
        lines = [f"tasks: " + (", ".join(f"{k}={v}" for k, v in sorted(s["counts"].items())) or "none yet")]
        for t in s["tasks"]:
            if t["kind"] not in ("ok", "running"):
                lines.append(f"  {t['capability'] or t['task_id']}: {t['label']}"
                             + (f" ({t['failed']}/{t['attempted']} operations failed)"
                                if t["kind"] == "partial" and t["attempted"] else "")
                             + (f" - {t['reason']}" if t["reason"] and t["kind"] != "partial" else ""))
        for q in s["pending_questions"]:
            lines.append(f"AWAITING OPERATOR: {q.get('capability', '?')} capture silent "
                         f"({q.get('reason', '?')}): {q.get('detail', '')}")
        b = s["budget"]
        if b["halted"]:
            lines.append(f"LLM BUDGET HALTED: {b['halt_reason']}")
        elif b["warned"]:
            lines.append(f"LLM budget warning: ${b['spent_usd']:.4f} spent")
        if s["audit"]["state"] == "degraded":
            lines.append(f"AUDIT DEGRADED: {s['audit']['detail']}")
        if s["cancel_requested"]:
            lines.append(f"cancel requested: {s['cancel_requested']}")
        return lines


def verdict(summary: dict, state: "EngagementState | None" = None) -> tuple[str, list[str]]:
    """('complete' | 'INCOMPLETE', reasons) for a run_engagement summary.

    The engagement loop finishing is not the same as the engagement being fully
    executed: anything partial, failed, cancelled, unaudited or budget-halted is said so.
    """
    reasons: list[str] = []
    for run in summary.get("incomplete_runs") or []:
        reasons.append(f"{run['capability']} via {run['tool']} = {run['outcome']} "
                       f"({run['failed']}/{run['attempted']} operations failed)")
    failed = summary.get("failed_objectives") or []
    for f in failed[:3]:
        reasons.append(f"objective failed: {str(f)[:160]}")
    if len(failed) > 3:
        reasons.append(f"{len(failed) - 3} more objective(s) failed")
    unrun = summary.get("unrun_capabilities") or []
    for u in unrun[:3]:
        reasons.append(f"not run: {u['capability']} ({u['reason']})")
    if len(unrun) > 3:
        reasons.append(f"{len(unrun) - 3} more capability(ies) not run")
    audit = summary.get("audit") or {}
    if audit.get("health", {}).get("state") == "degraded":
        reasons.append("audit degraded")
    if audit.get("verification") and not audit["verification"].get("ok", True):
        reasons.append("audit ledger failed verification")
    prov = summary.get("provenance") or {}
    if prov.get("integrity_failures"):
        reasons.append("evidence integrity failure")
    if prov.get("persist_failures"):
        reasons.append("evidence/replay writes failed")
    if (summary.get("budget") or {}).get("halted"):
        reasons.append("LLM budget halted")
    if summary.get("status") and summary["status"] not in ("complete", "completed", "goal_achieved"):
        reasons.append(f"engagement {summary['status']}")
    if state is not None:
        label = {"failed": "failed", "timed_out": "timed out", "cancelled": "cancelled",
                 "blocked": "blocked or declined", "skipped": "skipped by the operator"}
        for kind, count in sorted(state.snapshot()["counts"].items()):
            if kind in label:
                reasons.append(f"{count} task(s) {label[kind]}")
    return ("INCOMPLETE" if reasons else "complete"), reasons
