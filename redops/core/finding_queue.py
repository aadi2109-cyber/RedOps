"""Priority queue of findings awaiting investigation.

Ordering comes from core.priority.priority(). Findings are re-scored when
their status or confidence changes, so the next pop always reflects the
latest evidence. A finding is handed out at most once per status: after an
investigation records a new status it re-enters the queue.
"""
from __future__ import annotations

import heapq
from itertools import count

from redops.core.priority import priority

# Statuses that have already been investigated and need no further work.
TERMINAL_STATUSES = frozenset({"exploited", "blocked", "rejected", "stale"})


class FindingQueue:
    def __init__(self) -> None:
        self._heap: list[tuple[float, int, str, str]] = []
        self._latest: dict[str, tuple[float, str]] = {}  # finding_id -> (priority, status)
        self._seq = count()

    def push(self, finding_id: str, severity: str, confidence: float,
             finding_type: str, evidence: dict | None = None, status: str = "observed") -> float:
        """Add or re-score a finding. Returns its priority."""
        score = priority(severity, confidence, finding_type, evidence)
        if status in TERMINAL_STATUSES or score <= 0.0:
            # Nothing to investigate: drop any stale queued entry for this finding.
            self._latest.pop(finding_id, None)
            return score
        self._latest[finding_id] = (score, status)
        heapq.heappush(self._heap, (-score, next(self._seq), finding_id, status))
        return score

    def pop(self) -> tuple[str, float] | None:
        """Return (finding_id, priority) for the highest-priority live entry, or None."""
        while self._heap:
            neg, _, fid, status = heapq.heappop(self._heap)
            latest = self._latest.get(fid)
            # Skip superseded entries (re-scored or removed since they were pushed).
            if latest is None or latest[1] != status or latest[0] != -neg:
                continue
            del self._latest[fid]
            return fid, -neg
        return None

    def __len__(self) -> int:
        return len(self._latest)
