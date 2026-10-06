"""TUI state, kept free of Textual so it can be unit-tested directly.

- finding_rows: findings ordered by priority (core.priority).
- investigation_rows: investigation results read from the operator log.
- GateQueue: pending gates shared between the engagement thread and the UI.
"""
from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from redops.core.priority import priority


def finding_rows(findings: list[dict]) -> list[tuple]:
    """(priority, severity, type, title, state, target), highest priority first."""
    rows = []
    for f in findings:
        conf = f.get("trust_score", f.get("llm_confidence", 0.5))
        score = priority(str(f.get("severity", "info")), float(conf or 0.0),
                         str(f.get("type", "")), f.get("evidence") or {})
        rows.append((score, str(f.get("severity", "info")), str(f.get("type", "")),
                     str(f.get("title", "")), str(f.get("state", "observed")),
                     str(f.get("target") or f.get("value") or "")))
    rows.sort(key=lambda r: r[0], reverse=True)
    return rows


def investigation_rows(log_path: Path, engagement_id: str) -> list[tuple]:
    """(finding_id, playbook, new_status, steps_run, pending_approvals) for one engagement."""
    if not log_path.exists():
        return []
    rows = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        if d.get("event") != "investigation_completed" or d.get("engagement_id") != engagement_id:
            continue
        rows.append((str(d.get("finding_id", "")), str(d.get("playbook", "")), str(d.get("new_status", "")),
                     ", ".join(d.get("steps_run") or []), ", ".join(d.get("pending_approvals") or [])))
    return rows


@dataclass
class PendingGate:
    engagement_id: str
    phase: str
    reason: str


@dataclass
class GateQueue:
    """Gates raised by the engagement thread. The thread never blocks: it records the
    gate and returns; the operator answers from the UI."""
    _pending: list[PendingGate] = field(default_factory=list)
    _decided: set[tuple[str, str]] = field(default_factory=set)
    _orchestrators: dict[str, Any] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def raise_gate(self, engagement_id: str, phase: str, reason: str, orchestrator: Any) -> None:
        key = (engagement_id, phase)
        with self._lock:
            self._orchestrators[engagement_id] = orchestrator
            if key in self._decided or any(g.engagement_id == engagement_id and g.phase == phase for g in self._pending):
                return
            self._pending.append(PendingGate(engagement_id, phase, reason))

    def pending(self, engagement_id: str | None = None) -> list[PendingGate]:
        with self._lock:
            return [g for g in self._pending if engagement_id in (None, g.engagement_id)]

    def decide(self, engagement_id: str, phase: str, approve: bool) -> bool:
        """Operator answer. Returns False when there is nothing pending for that gate."""
        with self._lock:
            match = next((g for g in self._pending if g.engagement_id == engagement_id and g.phase == phase), None)
            orch = self._orchestrators.get(engagement_id)
            if match is None or orch is None:
                return False
            self._pending.remove(match)
            self._decided.add((engagement_id, phase))
        if approve:
            orch.approve_gate(engagement_id, phase)
        else:
            orch.decline_gate(engagement_id, phase)
        return True
