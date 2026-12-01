from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from peewee import CharField, DateTimeField, ForeignKeyField, IntegerField, TextField

try:
    from .engagement import BaseRecord, EngagementRecord
except ImportError:
    from models.engagement import BaseRecord, EngagementRecord


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class FindingRecord(BaseRecord):
    finding_id = CharField(unique=True, index=True)
    engagement = ForeignKeyField(EngagementRecord, backref="findings", on_delete="CASCADE")
    phase = CharField()
    title = CharField()
    severity = CharField(default="info")
    description = TextField(default="")
    evidence_json = TextField(default="{}")
    created_at = DateTimeField(default=utc_now)
    # v0.2 provenance fields (added via migration for existing DBs)
    parent_finding_id = CharField(null=True)
    confidence_source = CharField(default="tool")
    port = IntegerField(null=True)
    path = CharField(null=True)
    cve_id = CharField(null=True)
    cvss_vector = CharField(null=True)
    mitre_technique = CharField(null=True)
    producing_tool = CharField(default="")
    tool_version = CharField(default="")
    producing_module = CharField(default="")
    evidence = TextField(default="")
    artifacts_json = TextField(default="[]")
    llm_model = CharField(null=True)
    llm_version = CharField(null=True)
    llm_prompt_id = CharField(null=True)
    llm_reasoning = TextField(null=True)
    tool_command = TextField(default="")
    tool_options_json = TextField(default="{}")
    raw_output_hash = CharField(default="")


class FindingState:
    CANDIDATE  = "candidate"
    OBSERVED   = "observed"
    VERIFIED   = "verified"
    REPORTABLE = "reportable"
    REJECTED   = "rejected"
    STALE      = "stale"


@dataclass
class Finding:
    engagement_id: str
    phase: str
    title: str
    severity: str = "info"
    description: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    finding_id: str = field(default_factory=lambda: str(uuid4()))
    created_at: datetime = field(default_factory=utc_now)
    # v0.3 lifecycle state + type
    state: str = "observed"    # FindingState value — managed solely by FindingLifecycle
    type: str = ""             # capability-contract type (subdomain, open_port, etc.)
    target: str = ""           # specific target this finding describes
    trust_score: float = 0.2   # kernel trust score (0.0-1.0); raised by corroboration
    llm_confidence: float = 0.0
    cvss_score: float = 0.0
    # v0.2 provenance
    parent_finding_id: str | None = None
    confidence_source: str = "tool"
    port: int | None = None
    path: str | None = None
    cve_id: str | None = None
    cvss_vector: str | None = None
    mitre_technique: str | None = None
    producing_tool: str = ""
    tool_version: str = ""
    producing_module: str = ""
    evidence_text: str = ""
    artifacts: list[str] = field(default_factory=list)
    llm_model: str | None = None
    llm_version: str | None = None
    llm_prompt_id: str | None = None
    llm_reasoning: str | None = None
    tool_command: str = ""
    tool_options: dict = field(default_factory=dict)
    raw_output_hash: str = ""
    # Execution provenance, stamped by ExecutionEngine (see docs/evidence-provenance.md)
    operation_id: str = ""        # the operation (ledger/replay id) that produced this finding
    source_capability: str = ""
    evidence_id: str = ""         # EvidenceStore record for this finding
    evidence_hash: str = ""       # its SHA-256 integrity hash


_PROVENANCE_COLUMNS = [
    ("parent_finding_id", "TEXT"),
    ("confidence_source", "TEXT DEFAULT 'tool'"),
    ("port", "INTEGER"),
    ("path", "TEXT"),
    ("cve_id", "TEXT"),
    ("cvss_vector", "TEXT"),
    ("mitre_technique", "TEXT"),
    ("producing_tool", "TEXT DEFAULT ''"),
    ("tool_version", "TEXT DEFAULT ''"),
    ("producing_module", "TEXT DEFAULT ''"),
    ("evidence", "TEXT DEFAULT ''"),
    ("artifacts_json", "TEXT DEFAULT '[]'"),
    ("llm_model", "TEXT"),
    ("llm_version", "TEXT"),
    ("llm_prompt_id", "TEXT"),
    ("llm_reasoning", "TEXT"),
    ("tool_command", "TEXT DEFAULT ''"),
    ("tool_options_json", "TEXT DEFAULT '{}'"),
    ("raw_output_hash", "TEXT DEFAULT ''"),
]


def migrate_finding_schema(db_path: str | None = None) -> None:
    if db_path and db_path != ":memory:":
        conn = sqlite3.connect(db_path)
    elif db_path == ":memory:":
        # For testing: create a temp DB with the table then migrate
        conn = sqlite3.connect(":memory:")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS findingrecord "
            "(finding_id TEXT, phase TEXT, title TEXT, severity TEXT, description TEXT, evidence_json TEXT, created_at TEXT)"
        )
    else:
        from redops.models.engagement import database
        conn = sqlite3.connect(str(database.database))
    try:
        for col_name, col_def in _PROVENANCE_COLUMNS:
            try:
                conn.execute(f"ALTER TABLE findingrecord ADD COLUMN {col_name} {col_def}")
                conn.commit()
            except sqlite3.OperationalError as exc:
                if "duplicate column" in str(exc).lower():
                    pass
                else:
                    raise
    finally:
        conn.close()
