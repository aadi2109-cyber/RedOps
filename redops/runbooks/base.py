from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Runbook:
    id:                    str
    name:                  str
    description:           str
    opsec_level:           str          # SILENT|CAUTIOUS|NORMAL|AGGRESSIVE
    phases:                list[str]
    excluded_capabilities: list[str] = field(default_factory=list)
    gates:                 list[str] = field(default_factory=list)  # phase names requiring operator gate
