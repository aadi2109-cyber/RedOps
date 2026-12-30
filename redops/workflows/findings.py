"""findings.py — the read-only view of an engagement's findings that conditions and loops query."""
from __future__ import annotations

from typing import Any

_MAX_ROWS = 2000


def _row(f: Any) -> dict:
    def get(key: str, default=None):
        value = f.get(key, default)
        return default if value is None else value
    return {
        "id": get("finding_id", get("id", "")), "type": get("type", ""), "severity": str(get("severity", "info")).lower(),
        "state": get("state", ""), "target": get("target", ""), "port": get("port"), "path": get("path"),
        "title": get("title", ""), "tool": get("producing_tool", ""), "evidence": get("evidence", {}) or {},
    }


def _matches(row: dict, filters: dict) -> bool:
    for key, want in filters.items():
        if key == "contains":
            hay = f"{row['title']} {row['target']} {row['path'] or ''}".lower()
            if not any(str(w).lower() in hay for w in (want if isinstance(want, list) else [want])):
                return False
            continue
        have = row.get(key)
        wants = want if isinstance(want, list) else [want]
        if not any(_same(have, w) for w in wants):
            return False
    return True


def _same(have: Any, want: Any) -> bool:
    if isinstance(have, str) and isinstance(want, str):
        return have.lower() == want.lower()
    return have == want


class StoreFindings:
    """Findings of one engagement, read from the FactStore every time (so a loop sees what the last step wrote)."""

    def __init__(self, memory, engagement_id: str) -> None:
        self._memory = memory
        self._engagement_id = engagement_id

    def query(self, **filters) -> list[dict]:
        rows = [_row(f) for f in self._memory.get_findings(engagement_id=self._engagement_id)]
        return [r for r in rows if _matches(r, filters)][:_MAX_ROWS]


class ListFindings:
    """A fixed list of finding dicts (tests, dry runs)."""

    def __init__(self, rows: list[dict] | None = None) -> None:
        self.rows = rows if rows is not None else []

    def query(self, **filters) -> list[dict]:
        return [r for r in (_row(x) for x in self.rows) if _matches(r, filters)][:_MAX_ROWS]
