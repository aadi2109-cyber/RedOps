from __future__ import annotations

from dataclasses import dataclass, field
from uuid import uuid4


@dataclass
class ObjectiveTemplate:
    id:               str
    description:      str          # outcome-based — "Obtain X" not "Run X"
    capabilities:     list[str]    # capability IDs relevant to this objective
    success_criteria: list[str]    # finding conditions that prove this objective met
    gate:             bool


@dataclass
class MissionObjective:
    template_id:       str
    goal_id:           str
    engagement_id:     str
    description:       str
    capabilities:      list[str]
    success_criteria:  list[str]
    gate:              bool
    id:                str = field(default_factory=lambda: str(uuid4()))
    status:            str = "PENDING"  # PENDING|ACTIVE|COMPLETE|SKIPPED|FAILED
    findings_produced: list[str] = field(default_factory=list)
    failure_reason:    str | None = None
    attempt_count:     int = 0
