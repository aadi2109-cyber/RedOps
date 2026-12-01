"""
ReplayLog — ordered record of every tool operation in an engagement.

Lets you reconstruct what ran, in what order, with what options, so the
engagement can be reproduced, audited, or re-run from any checkpoint.
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from redops.kernel.redaction import redact


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class OperationRecord:
    engagement_id: str
    capability_id: str
    tool: str
    target: str
    options: dict
    status: str = "success"
    operation_id: str = field(default_factory=lambda: uuid4().hex)
    fact_ids: list[str] = field(default_factory=list)
    duration_ms: int = 0
    timestamp: str = field(default_factory=_utc)


_DDL = """
CREATE TABLE IF NOT EXISTS k_replay (
    operation_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    capability_id TEXT DEFAULT '',
    tool TEXT DEFAULT '',
    target TEXT DEFAULT '',
    options_json TEXT DEFAULT '{}',
    status TEXT DEFAULT 'success',
    fact_ids_json TEXT DEFAULT '[]',
    duration_ms INTEGER DEFAULT 0,
    timestamp TEXT
)
"""


class ReplayLog:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._conn.execute(_DDL)
        self._conn.commit()

    @classmethod
    def from_path(cls, db_path: str) -> "ReplayLog":
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path, check_same_thread=False)
        return cls(conn)

    def record(self, op: OperationRecord) -> str:
        """Append an operation record. Returns operation_id."""
        self._conn.execute(
            "INSERT OR REPLACE INTO k_replay "
            "(operation_id, engagement_id, capability_id, tool, target, options_json, "
            " status, fact_ids_json, duration_ms, timestamp) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                op.operation_id,
                op.engagement_id,
                op.capability_id,
                op.tool,
                op.target,
                json.dumps(redact(op.options), default=str),
                op.status,
                json.dumps(op.fact_ids),
                op.duration_ms,
                op.timestamp,
            ),
        )
        self._conn.commit()
        return op.operation_id

    def get_sequence(self, engagement_id: str) -> list[OperationRecord]:
        """Return all operations for an engagement in chronological order."""
        rows = self._conn.execute(
            "SELECT operation_id, engagement_id, capability_id, tool, target, options_json, "
            "status, fact_ids_json, duration_ms, timestamp "
            "FROM k_replay WHERE engagement_id=? ORDER BY timestamp, rowid",
            (engagement_id,),
        ).fetchall()
        return [
            OperationRecord(
                operation_id=r[0],
                engagement_id=r[1],
                capability_id=r[2],
                tool=r[3],
                target=r[4],
                options=json.loads(r[5] or "{}"),
                status=r[6],
                fact_ids=json.loads(r[7] or "[]"),
                duration_ms=r[8],
                timestamp=r[9],
            )
            for r in rows
        ]

    def rebuild_plan(self, engagement_id: str) -> list[dict]:
        """Return a re-runnable sequence of {capability_id, tool, target, options} dicts."""
        ops = self.get_sequence(engagement_id)
        return [
            {
                "capability_id": op.capability_id,
                "tool": op.tool,
                "target": op.target,
                "options": op.options,
            }
            for op in ops
            if op.status in ("success", "zero_results", "partial")
        ]
