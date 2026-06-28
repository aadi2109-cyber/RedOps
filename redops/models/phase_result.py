from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from peewee import CharField, DateTimeField, ForeignKeyField, TextField

try:
    from .engagement import BaseRecord, EngagementRecord
except ImportError:
    from models.engagement import BaseRecord, EngagementRecord


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class PhaseExecutionRecord(BaseRecord):
    execution_id = CharField(unique=True, index=True)
    engagement = ForeignKeyField(EngagementRecord, backref="phase_executions", on_delete="CASCADE")
    phase = CharField()
    from_state = CharField()
    to_state = CharField()
    actor = CharField()
    message = TextField(default="")
    data_json = TextField(default="{}")
    created_at = DateTimeField(default=utc_now)


@dataclass(slots=True)
class PhaseResult:
    phase: str
    success: bool
    message: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    execution_id: str = field(default_factory=lambda: str(uuid4()))
    created_at: datetime = field(default_factory=utc_now)
