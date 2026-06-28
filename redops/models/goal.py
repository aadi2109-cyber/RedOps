from __future__ import annotations

from dataclasses import dataclass, field
from uuid import uuid4


@dataclass
class Goal:
    description:         str
    success_conditions:  list[str]
    id:                  str = field(default_factory=lambda: str(uuid4()))
    achieved:            bool = False
    achieved_condition:  str | None = None
    evidence_finding_id: str | None = None
