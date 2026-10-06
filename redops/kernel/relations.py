"""
RelationStore — edge graph between kernel facts.

Relation types:
  corroborates  — two tools found the same thing (increases trust_score)
  affects       — a CVE/vulnerability affects a service/version fact
  param_of      — a web_form/web_param fact lives under a web_path fact
  hosted_on     — a web_path or service is hosted on an open_port fact
  enables       — a verified finding is an input to another (e.g. disclosure -> exploit)
  requires      — a finding's exploit needs a precondition finding to hold first
  yields        — a verified finding produces new access (e.g. SQLi -> credentials)

Chain edges (enables/requires/yields) must only be added when both ends have
evidence; the investigator enforces this, not the store.

The corroboration edge also bumps trust_score on both linked facts via FactStore.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


CORROBORATES = "corroborates"
AFFECTS = "affects"
PARAM_OF = "param_of"
HOSTED_ON = "hosted_on"
ENABLES = "enables"
REQUIRES = "requires"
YIELDS = "yields"

_TRUST_CORROBORATION_BUMP = 0.3


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Relation:
    from_fact_id: str
    to_fact_id: str
    relation_type: str
    strength: float = 1.0
    source: str = ""
    id: str = field(default_factory=lambda: uuid4().hex)
    timestamp: str = field(default_factory=_utc)


_DDL = """
CREATE TABLE IF NOT EXISTS k_relations (
    id TEXT PRIMARY KEY,
    from_fact_id TEXT NOT NULL,
    to_fact_id TEXT NOT NULL,
    relation_type TEXT NOT NULL,
    strength REAL DEFAULT 1.0,
    source TEXT DEFAULT '',
    timestamp TEXT,
    UNIQUE(from_fact_id, to_fact_id, relation_type)
)
"""


class RelationStore:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._conn.execute(_DDL)
        self._conn.commit()
        self._fact_store = None

    @classmethod
    def from_path(cls, db_path: str) -> "RelationStore":
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path, check_same_thread=False)
        return cls(conn)

    def bind_fact_store(self, fact_store) -> None:
        """Bind a FactStore so corroboration can update trust scores."""
        self._fact_store = fact_store

    def add(
        self,
        from_fact_id: str,
        to_fact_id: str,
        relation_type: str,
        strength: float = 1.0,
        source: str = "",
    ) -> Relation:
        rel = Relation(
            from_fact_id=from_fact_id,
            to_fact_id=to_fact_id,
            relation_type=relation_type,
            strength=strength,
            source=source,
        )
        self._conn.execute(
            "INSERT OR IGNORE INTO k_relations (id, from_fact_id, to_fact_id, relation_type, strength, source, timestamp) "
            "VALUES (?,?,?,?,?,?,?)",
            (rel.id, rel.from_fact_id, rel.to_fact_id, rel.relation_type,
             rel.strength, rel.source, rel.timestamp),
        )
        self._conn.commit()
        return rel

    def add_corroboration(self, fact_id_a: str, fact_id_b: str, source: str = "") -> float:
        """
        Add a corroborates edge between two facts and bump both trust scores.
        Returns the new trust_score of fact_id_a.
        """
        self.add(fact_id_a, fact_id_b, CORROBORATES, strength=1.0, source=source)
        self.add(fact_id_b, fact_id_a, CORROBORATES, strength=1.0, source=source)

        if self._fact_store:
            for fid in (fact_id_a, fact_id_b):
                current = self._fact_store.get_trust_score(fid)
                new_score = min(1.0, current + _TRUST_CORROBORATION_BUMP)
                self._fact_store.update_trust_score(fid, new_score)
            return self._fact_store.get_trust_score(fact_id_a)
        return 0.0

    def neighbors(self, fact_id: str, relation_type: str | None = None) -> list[str]:
        """Return fact IDs related to fact_id (outbound edges)."""
        if relation_type:
            rows = self._conn.execute(
                "SELECT to_fact_id FROM k_relations WHERE from_fact_id=? AND relation_type=?",
                (fact_id, relation_type),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT to_fact_id FROM k_relations WHERE from_fact_id=?",
                (fact_id,),
            ).fetchall()
        return [r[0] for r in rows]

    def get_all(self, fact_id: str) -> list[Relation]:
        rows = self._conn.execute(
            "SELECT id, from_fact_id, to_fact_id, relation_type, strength, source, timestamp "
            "FROM k_relations WHERE from_fact_id=? OR to_fact_id=?",
            (fact_id, fact_id),
        ).fetchall()
        return [
            Relation(
                id=r[0], from_fact_id=r[1], to_fact_id=r[2],
                relation_type=r[3], strength=r[4], source=r[5], timestamp=r[6],
            )
            for r in rows
        ]
