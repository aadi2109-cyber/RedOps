from __future__ import annotations

from dataclasses import dataclass

OPSEC_LEVELS = ["SILENT", "CAUTIOUS", "NORMAL", "AGGRESSIVE"]


@dataclass
class OpsecPolicy:
    level: str  # SILENT|CAUTIOUS|NORMAL|AGGRESSIVE

    @property
    def allows_active(self) -> bool:
        return self.level != "SILENT"

    @property
    def max_threads(self) -> int:
        return {"SILENT": 1, "CAUTIOUS": 5, "NORMAL": 20, "AGGRESSIVE": 100}.get(self.level, 5)

    @property
    def nmap_timing(self) -> str:
        return {"SILENT": "T1", "CAUTIOUS": "T2", "NORMAL": "T4", "AGGRESSIVE": "T5"}.get(self.level, "T3")

    @property
    def ffuf_threads(self) -> int:
        return {"SILENT": 1, "CAUTIOUS": 10, "NORMAL": 50, "AGGRESSIVE": 200}.get(self.level, 10)


def get_policy(level: str) -> OpsecPolicy:
    if level not in OPSEC_LEVELS:
        raise ValueError(f"Unknown opsec level: {level!r}. Must be one of {OPSEC_LEVELS}")
    return OpsecPolicy(level=level)


def tighten(current_level: str) -> str | None:
    """Return the next quieter opsec level, or None if already at SILENT."""
    idx = OPSEC_LEVELS.index(current_level)
    if idx == 0:
        return None
    return OPSEC_LEVELS[idx - 1]
