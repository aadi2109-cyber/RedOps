"""
EvidenceStore — first-class evidence entities linked to facts and operations.

Each record captures proof from a tool run and its provenance:
- the operation (Ledger/ReplayLog id), engagement and source capability that produced it
- the command / request and the (redacted) response or snippet
- a SHA-256 integrity hash over the whole record, checked by ``verify``

Storage policy (one raw payload, one place): a tool run's raw output is stored once,
as an *operation-level* record whose ``fact_id`` is ``op:<operation_id>``. Per-finding
records hold only the finding's own structured evidence plus ``extra["raw_ref"]``
pointing at that operation record, never a second copy of the raw output.

Everything is redacted (``redops.kernel.redaction``) before it is written, so
credentials never reach the evidence table.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from redops.kernel.redaction import redact, redact_string


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


OPERATION_FACT_PREFIX = "op:"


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
    engagement_id: str = ""
    capability: str = ""
    sha256: str = ""  # set by EvidenceStore.attach; recomputed by verify()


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
    timestamp TEXT,
    engagement_id TEXT DEFAULT '',
    capability TEXT DEFAULT '',
    sha256 TEXT DEFAULT ''
)
"""
# Columns added after the first release; added in place to older databases.
_ADDED_COLUMNS = (
    ("engagement_id", "TEXT DEFAULT ''"),
    ("capability", "TEXT DEFAULT ''"),
    ("sha256", "TEXT DEFAULT ''"),
)
_COLUMNS = (
    "id, fact_id, operation_id, tool_name, tool_version, tool_command, request_raw, "
    "response_raw, response_snippet, extra_json, timestamp, engagement_id, capability, sha256"
)


def compute_hash(ev: Evidence) -> str:
    """SHA-256 over every content field of the record (not the hash itself)."""
    body = {
        "id": ev.id, "fact_id": ev.fact_id, "operation_id": ev.operation_id,
        "engagement_id": ev.engagement_id, "capability": ev.capability,
        "tool_name": ev.tool_name, "tool_version": ev.tool_version,
        "tool_command": ev.tool_command, "request_raw": ev.request_raw,
        "response_raw": ev.response_raw, "response_snippet": ev.response_snippet,
        "extra": ev.extra, "timestamp": ev.timestamp,
    }
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode()
    ).hexdigest()


class EvidenceStore:
    """Stores and retrieves evidence records linked to kernel facts."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._conn.execute(_DDL)
        existing = {r[1] for r in self._conn.execute("PRAGMA table_info(k_evidence)")}
        for name, ddl in _ADDED_COLUMNS:
            if name not in existing:
                self._conn.execute(f"ALTER TABLE k_evidence ADD COLUMN {name} {ddl}")
        self._conn.execute("CREATE INDEX IF NOT EXISTS k_evidence_fact ON k_evidence(fact_id)")
        self._conn.execute("CREATE INDEX IF NOT EXISTS k_evidence_op ON k_evidence(operation_id)")
        self._conn.commit()

    @classmethod
    def from_path(cls, db_path: str) -> "EvidenceStore":
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path, check_same_thread=False)
        return cls(conn)

    def attach(self, evidence: Evidence) -> str:
        """Redact, hash and store an evidence record. Returns the evidence id.

        The caller's object is updated in place with the stored (redacted) values and
        its ``sha256``, so what it holds is exactly what was persisted.
        """
        evidence.tool_command = redact_string(evidence.tool_command or "")
        evidence.request_raw = redact_string(evidence.request_raw or "")
        evidence.response_raw = redact_string(evidence.response_raw or "")
        evidence.response_snippet = redact_string(evidence.response_snippet or "")
        evidence.extra = redact(evidence.extra or {})
        evidence.sha256 = compute_hash(evidence)
        self._conn.execute(
            f"INSERT OR REPLACE INTO k_evidence ({_COLUMNS}) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                evidence.id, evidence.fact_id, evidence.operation_id, evidence.tool_name,
                evidence.tool_version, evidence.tool_command, evidence.request_raw,
                evidence.response_raw, evidence.response_snippet,
                json.dumps(evidence.extra, default=str), evidence.timestamp,
                evidence.engagement_id, evidence.capability, evidence.sha256,
            ),
        )
        self._conn.commit()
        return evidence.id

    @staticmethod
    def _row(r) -> Evidence:
        return Evidence(
            id=r[0], fact_id=r[1], operation_id=r[2], tool_name=r[3], tool_version=r[4],
            tool_command=r[5], request_raw=r[6], response_raw=r[7], response_snippet=r[8],
            extra=json.loads(r[9] or "{}"), timestamp=r[10], engagement_id=r[11] or "",
            capability=r[12] or "", sha256=r[13] or "",
        )

    def _select(self, where: str, params: tuple) -> list[Evidence]:
        rows = self._conn.execute(
            f"SELECT {_COLUMNS} FROM k_evidence WHERE {where} ORDER BY timestamp, rowid", params
        ).fetchall()
        return [self._row(r) for r in rows]

    def get(self, evidence_id: str) -> Evidence | None:
        found = self._select("id=?", (evidence_id,))
        return found[0] if found else None

    def get_chain(self, fact_id: str) -> list[Evidence]:
        """Return all evidence records for a given fact, oldest first."""
        return self._select("fact_id=?", (fact_id,))

    def get_by_operation(self, operation_id: str) -> list[Evidence]:
        return self._select("operation_id=?", (operation_id,))

    def for_engagement(self, engagement_id: str) -> list[Evidence]:
        return self._select("engagement_id=?", (engagement_id,))

    def verify(self, evidence_id: str) -> bool:
        """True if the stored record still matches the hash taken when it was written."""
        ev = self.get(evidence_id)
        return bool(ev and ev.sha256 and compute_hash(ev) == ev.sha256)

    def verify_engagement(self, engagement_id: str) -> list[str]:
        """Ids of the engagement's evidence records that fail their integrity hash."""
        return [e.id for e in self.for_engagement(engagement_id)
                if not (e.sha256 and compute_hash(e) == e.sha256)]
