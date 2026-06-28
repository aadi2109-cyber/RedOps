from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from peewee import CharField, DateTimeField, Model, SqliteDatabase, TextField

database = SqliteDatabase(None)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class BaseRecord(Model):
    class Meta:
        database = database


class EngagementRecord(BaseRecord):
    engagement_id = CharField(unique=True, index=True)
    name = CharField()
    status = CharField(default="created")
    current_phase = CharField(null=True)
    scope_json = TextField(default="{}")
    metadata_json = TextField(default="{}")
    execution_graph_json = TextField(default="{}")
    created_at = DateTimeField(default=utc_now)
    updated_at = DateTimeField(default=utc_now)


@dataclass
class Engagement:
    # v0.2 compat fields
    name: str
    scope: dict[str, Any]
    engagement_id: str = field(default_factory=lambda: str(uuid4()))
    metadata: dict[str, Any] = field(default_factory=dict)
    status: str = "created"
    current_phase: str | None = None
    # v0.3 fields
    target: str = ""
    target_type: str = "domain"
    runbook_id: str = "full-pentest"
    opsec_level: str = "NORMAL"
    goal_description: str = ""
    started_at: "datetime | None" = None
    completed_at: "datetime | None" = None

    @property
    def id(self) -> str:
        return self.engagement_id


def initialize_database(path: str | Path) -> SqliteDatabase:
    db_path = Path(path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if database.is_closed() is False:
        database.close()
    database.init(str(db_path))
    database.connect(reuse_if_open=True)
    return database
