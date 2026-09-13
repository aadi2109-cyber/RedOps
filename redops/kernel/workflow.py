"""
WorkflowState — persisted goal-driven workflow for an engagement.

Replaces the orchestrator's in-memory objective list with a durable store
so engagements can survive restarts and the LLM can review the full plan.
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class WorkflowObjective:
    id: str
    description: str
    tool_categories: list[str] = field(default_factory=list)
    done_when: str = ""
    requires_gate: bool = False
    status: str = "pending"   # pending | active | completed | failed | skipped
    summary: str = ""
    started_at: str = ""
    completed_at: str = ""


@dataclass
class WorkflowState:
    engagement_id: str
    goal: str
    runbook_id: str
    objectives: list[WorkflowObjective] = field(default_factory=list)
    active_objective_id: str = ""
    status: str = "pending"   # pending | running | completed | failed
    decomposed_by: str = ""   # "llm" | "template" | "operator"
    created_at: str = field(default_factory=_utc)
    updated_at: str = field(default_factory=_utc)


_DDL = """
CREATE TABLE IF NOT EXISTS k_workflow (
    engagement_id TEXT PRIMARY KEY,
    goal TEXT DEFAULT '',
    runbook_id TEXT DEFAULT '',
    objectives_json TEXT DEFAULT '[]',
    active_objective_id TEXT DEFAULT '',
    status TEXT DEFAULT 'pending',
    decomposed_by TEXT DEFAULT '',
    created_at TEXT,
    updated_at TEXT
)
"""


class WorkflowStore:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._conn.execute(_DDL)
        self._conn.commit()

    @classmethod
    def from_path(cls, db_path: str) -> "WorkflowStore":
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path, check_same_thread=False)
        return cls(conn)

    def save(self, state: WorkflowState) -> None:
        state.updated_at = _utc()
        self._conn.execute(
            "INSERT OR REPLACE INTO k_workflow "
            "(engagement_id, goal, runbook_id, objectives_json, active_objective_id, "
            " status, decomposed_by, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (
                state.engagement_id,
                state.goal,
                state.runbook_id,
                json.dumps([_obj_to_dict(o) for o in state.objectives], default=str),
                state.active_objective_id,
                state.status,
                state.decomposed_by,
                state.created_at,
                state.updated_at,
            ),
        )
        self._conn.commit()

    def load(self, engagement_id: str) -> WorkflowState | None:
        row = self._conn.execute(
            "SELECT goal, runbook_id, objectives_json, active_objective_id, "
            "status, decomposed_by, created_at, updated_at "
            "FROM k_workflow WHERE engagement_id=?",
            (engagement_id,),
        ).fetchone()
        if not row:
            return None
        objs_raw = json.loads(row[2] or "[]")
        objectives = [_dict_to_obj(o) for o in objs_raw]
        return WorkflowState(
            engagement_id=engagement_id,
            goal=row[0],
            runbook_id=row[1],
            objectives=objectives,
            active_objective_id=row[3],
            status=row[4],
            decomposed_by=row[5],
            created_at=row[6],
            updated_at=row[7],
        )

    def update_objective_status(
        self,
        engagement_id: str,
        objective_id: str,
        status: str,
        summary: str = "",
    ) -> None:
        state = self.load(engagement_id)
        if not state:
            return
        for obj in state.objectives:
            if obj.id == objective_id:
                obj.status = status
                obj.summary = summary
                if status == "active":
                    obj.started_at = _utc()
                elif status in ("completed", "failed", "skipped"):
                    obj.completed_at = _utc()
                break
        self.save(state)

    def advance(self, engagement_id: str) -> WorkflowObjective | None:
        """Mark current objective completed, activate the next pending one. Returns it or None."""
        state = self.load(engagement_id)
        if not state:
            return None
        current_id = state.active_objective_id
        found_current = False
        for obj in state.objectives:
            if obj.id == current_id:
                obj.status = "completed"
                obj.completed_at = _utc()
                found_current = True
            elif found_current and obj.status == "pending":
                obj.status = "active"
                obj.started_at = _utc()
                state.active_objective_id = obj.id
                self.save(state)
                return obj
        if found_current:
            state.status = "completed"
            state.active_objective_id = ""
            self.save(state)
        return None


def _obj_to_dict(o: WorkflowObjective) -> dict:
    return {
        "id": o.id,
        "description": o.description,
        "tool_categories": o.tool_categories,
        "done_when": o.done_when,
        "requires_gate": o.requires_gate,
        "status": o.status,
        "summary": o.summary,
        "started_at": o.started_at,
        "completed_at": o.completed_at,
    }


def _dict_to_obj(d: dict) -> WorkflowObjective:
    return WorkflowObjective(
        id=d.get("id", ""),
        description=d.get("description", ""),
        tool_categories=d.get("tool_categories", []),
        done_when=d.get("done_when", ""),
        requires_gate=d.get("requires_gate", False),
        status=d.get("status", "pending"),
        summary=d.get("summary", ""),
        started_at=d.get("started_at", ""),
        completed_at=d.get("completed_at", ""),
    )
