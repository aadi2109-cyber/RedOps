"""
EvidenceStore — first-class evidence entities linked to facts.

Each piece of evidence captures the raw proof from a tool run:
- The exact command / HTTP request that produced it
- The raw response / output snippet
- A link back to the operation_id (Ledger) and fact_id (FactStore)
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Evidence:
    fact_id: str
    tool_name: str
    tool_version: str = ""
    tool_command: str = ""
    operation_id: str = ""
    request_raw: str = ""
    response_raw: str = ""
    response_snippet: str = ""
    extra: dict = field(default_factory=dict)
    id: str = field(default_factory=lambda: uuid4().hex)
    timestamp: str = field(default_factory=_utc)


_DDL = """
CREATE TABLE IF NOT EXISTS k_evidence (
    id TEXT PRIMARY KEY,
    fact_id TEXT NOT NULL,
    operation_id TEXT DEFAULT '',
    tool_name TEXT DEFAULT '',
    tool_version TEXT DEFAULT '',
    tool_command TEXT DEFAULT '',
    request_raw TEXT DEFAULT '',
    response_raw TEXT DEFAULT '',
    response_snippet TEXT DEFAULT '',
    extra_json TEXT DEFAULT '{}',
    timestamp TEXT
)
"""


class EvidenceStore:
    """Stores and retrieves evidence records linked to kernel facts."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._conn.execute(_DDL)
        self._conn.commit()

    @classmethod
    def from_path(cls, db_path: str) -> "EvidenceStore":
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path, check_same_thread=False)
        return cls(conn)

    def attach(self, evidence: Evidence) -> str:
        """Store an evidence record. Returns the evidence id."""
        self._conn.execute(
            "INSERT OR REPLACE INTO k_evidence "
            "(id, fact_id, operation_id, tool_name, tool_version, tool_command, "
            " request_raw, response_raw, response_snippet, extra_json, timestamp) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                evidence.id,
                evidence.fact_id,
                evidence.operation_id,
                evidence.tool_name,
                evidence.tool_version,
                evidence.tool_command,
                evidence.request_raw,
                evidence.response_raw,
                evidence.response_snippet,
                json.dumps(evidence.extra, default=str),
                evidence.timestamp,
            ),
        )
        self._conn.commit()
        return evidence.id

    def get_chain(self, fact_id: str) -> list[Evidence]:
        """Return all evidence records for a given fact, oldest first."""
        rows = self._conn.execute(
            "SELECT id, fact_id, operation_id, tool_name, tool_version, tool_command, "
            "request_raw, response_raw, response_snippet, extra_json, timestamp "
            "FROM k_evidence WHERE fact_id=? ORDER BY timestamp",
            (fact_id,),
        ).fetchall()
        results = []
        for row in rows:
            results.append(Evidence(
                id=row[0],
                fact_id=row[1],
                operation_id=row[2],
                tool_name=row[3],
                tool_version=row[4],
                tool_command=row[5],
                request_raw=row[6],
                response_raw=row[7],
                response_snippet=row[8],
                extra=json.loads(row[9] or "{}"),
                timestamp=row[10],
            ))
        return results

    def get_by_operation(self, operation_id: str) -> list[Evidence]:
        rows = self._conn.execute(
            "SELECT id, fact_id, operation_id, tool_name, tool_version, tool_command, "
            "request_raw, response_raw, response_snippet, extra_json, timestamp "
            "FROM k_evidence WHERE operation_id=? ORDER BY timestamp",
            (operation_id,),
        ).fetchall()
        return [
            Evidence(
                id=r[0], fact_id=r[1], operation_id=r[2], tool_name=r[3],
                tool_version=r[4], tool_command=r[5], request_raw=r[6],
                response_raw=r[7], response_snippet=r[8],
                extra=json.loads(r[9] or "{}"), timestamp=r[10],
            )
            for r in rows
        ]
