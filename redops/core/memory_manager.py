from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path


class _DictNamespace:
    """Wraps a dict as both attribute-accessible and subscriptable. Used for finding lookups."""
    def __init__(self, d: dict) -> None:
        object.__setattr__(self, "_data", d)
        self.__dict__.update(d)

    def get(self, key, default=None):
        return self.__dict__.get(key, default)

    def __getitem__(self, key):
        return self._data[key]

    def __contains__(self, key):
        return key in self._data

    def __repr__(self) -> str:
        return f"_DictNamespace({self._data!r})"


@dataclass
class Observation:
    source: str
    content: dict
    timestamp: datetime
    phase: str


@dataclass
class MemorySnapshot:
    operational: list[Observation]
    recent_findings: list
    phase_summaries: dict[str, str]
    planning_context: str


@dataclass
class PlanningContext:
    text: str
    token_estimate: int
    included_phases: list[str]


_CREATE_FINDINGS = """
CREATE TABLE IF NOT EXISTS mm_findings (
    id TEXT PRIMARY KEY,
    phase TEXT,
    data_json TEXT,
    timestamp TEXT
)
"""
_CREATE_PHASE_RESULTS = """
CREATE TABLE IF NOT EXISTS mm_phase_results (
    phase TEXT PRIMARY KEY,
    data_json TEXT,
    timestamp TEXT
)
"""
_CREATE_NOTES = """
CREATE TABLE IF NOT EXISTS mm_operator_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    note TEXT,
    timestamp TEXT
)
"""
_CREATE_GRAPH = """
CREATE TABLE IF NOT EXISTS mm_graph_state (
    id INTEGER PRIMARY KEY,
    data_json TEXT,
    timestamp TEXT
)
"""
_CREATE_PHASE_SUMMARIES = """
CREATE TABLE IF NOT EXISTS mm_phase_summaries (
    phase TEXT PRIMARY KEY,
    summary TEXT,
    timestamp TEXT
)
"""
_CREATE_CAPABILITY_RUNS = """
CREATE TABLE IF NOT EXISTS mm_capability_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    capability_id TEXT,
    engagement_id TEXT,
    status TEXT,
    timestamp TEXT
)
"""


class MemoryManager:
    def __init__(self, db_path: str = ":memory:") -> None:
        Path(db_path).parent.mkdir(parents=True, exist_ok=True) if db_path != ":memory:" else None
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        for ddl in [_CREATE_FINDINGS, _CREATE_PHASE_RESULTS, _CREATE_NOTES, _CREATE_GRAPH, _CREATE_PHASE_SUMMARIES, _CREATE_CAPABILITY_RUNS]:
            self._conn.execute(ddl)
        self._conn.commit()
        self._operational: list[Observation] = []
        self._phase_summaries: dict[str, str] = {}

    def on_event(self, event) -> None:
        from redops.core.events import (
            FINDING_CREATED, HOST_DISCOVERED, MEMORY_UPDATED,
            PHASE_COMPLETED, PORT_MAP_UPDATED,
        )
        if event.type == FINDING_CREATED:
            self.write_finding(event.payload)
        elif event.type in (HOST_DISCOVERED, PORT_MAP_UPDATED):
            self.write_observation(Observation(
                source=event.publisher,
                content=event.payload,
                timestamp=event.timestamp,
                phase=event.payload.get("phase", ""),
            ))
        elif event.type == PHASE_COMPLETED:
            phase = event.payload.get("phase", "")
            summary = event.payload.get("summary", "")
            if phase and summary:
                self.update_phase_summary(phase, summary)
        elif event.type == MEMORY_UPDATED:
            pass

    # Layer 1
    def write_observation(self, obs: Observation) -> None:
        self._operational.append(obs)

    def flush_operational(self) -> list[Observation]:
        obs = list(self._operational)
        self._operational.clear()
        return obs

    # Layer 2
    def write_finding(self, finding: dict | object) -> str:
        data = finding if isinstance(finding, dict) else vars(finding)
        fid = str(data.get("finding_id") or data.get("id") or "")
        self._conn.execute(
            "INSERT OR REPLACE INTO mm_findings (id, phase, data_json, timestamp) VALUES (?,?,?,?)",
            (fid, data.get("phase", ""), json.dumps(data, default=str), datetime.now(timezone.utc).isoformat()),
        )
        self._conn.commit()
        return fid

    def get_finding(self, finding_id: str) -> "object | None":
        """Return a Finding-like namespace object by finding_id, or None."""
        row = self._conn.execute(
            "SELECT data_json FROM mm_findings WHERE id=?", (finding_id,)
        ).fetchone()
        if not row:
            return None
        data = json.loads(row[0])
        return _DictNamespace(data)

    def get_findings(
        self,
        phase: str | None = None,
        filters: dict = {},
        engagement_id: str | None = None,
    ) -> list:
        rows = self._conn.execute("SELECT data_json FROM mm_findings").fetchall()
        results = [json.loads(r[0]) for r in rows]
        if phase:
            results = [r for r in results if r.get("phase") == phase]
        if engagement_id:
            results = [r for r in results if r.get("engagement_id") == engagement_id]
        for key, val in filters.items():
            if key.endswith("__in"):
                field_name = key[:-4]
                results = [r for r in results if r.get(field_name) in val]
            else:
                results = [r for r in results if r.get(key) == val]
        return [_DictNamespace(r) for r in results]

    def record_capability_run(self, capability_id: str, engagement_id: str, status: str = "success") -> None:
        """Record that a capability ran. Used by planner to track graph traversal progress."""
        self._conn.execute(
            "INSERT INTO mm_capability_runs (capability_id, engagement_id, status, timestamp) VALUES (?,?,?,?)",
            (capability_id, engagement_id, status, datetime.now(timezone.utc).isoformat()),
        )
        self._conn.commit()

    def get_completed_capabilities(self, engagement_id: str) -> list[str]:
        """Return capability IDs that have run to completion (success or zero_results)."""
        rows = self._conn.execute(
            "SELECT DISTINCT capability_id FROM mm_capability_runs "
            "WHERE engagement_id=? AND status IN ('success', 'zero_results')",
            (engagement_id,),
        ).fetchall()
        return [r[0] for r in rows]

    def write_phase_result(self, result) -> None:
        data = result if isinstance(result, dict) else vars(result)
        phase = str(data.get("phase", ""))
        self._conn.execute(
            "INSERT OR REPLACE INTO mm_phase_results (phase, data_json, timestamp) VALUES (?,?,?)",
            (phase, json.dumps(data, default=str), datetime.now(timezone.utc).isoformat()),
        )
        self._conn.commit()

    def get_phase_result(self, phase: str):
        row = self._conn.execute(
            "SELECT data_json FROM mm_phase_results WHERE phase=?", (phase,)
        ).fetchone()
        return json.loads(row[0]) if row else None

    def write_operator_note(self, note: str) -> None:
        self._conn.execute(
            "INSERT INTO mm_operator_notes (note, timestamp) VALUES (?,?)",
            (note, datetime.now(timezone.utc).isoformat()),
        )
        self._conn.commit()

    def write_graph_state(self, graph) -> None:
        data = graph.to_dict() if hasattr(graph, "to_dict") else graph
        self._conn.execute(
            "INSERT OR REPLACE INTO mm_graph_state (id, data_json, timestamp) VALUES (1,?,?)",
            (json.dumps(data, default=str), datetime.now(timezone.utc).isoformat()),
        )
        self._conn.commit()

    # Layer 3
    def lookup_cve(self, cve_id: str) -> dict | None:
        return None

    def lookup_technique(self, mitre_id: str) -> dict | None:
        return None

    def get_tool_capability_meta(self, capability: str) -> list[dict]:
        return []

    # Layer 4
    def update_phase_summary(self, phase: str, summary: str) -> None:
        self._phase_summaries[phase] = summary
        self._conn.execute(
            "INSERT OR REPLACE INTO mm_phase_summaries (phase, summary, timestamp) VALUES (?,?,?)",
            (phase, summary, datetime.now(timezone.utc).isoformat()),
        )
        self._conn.commit()

    def get_planning_context(self, max_tokens: int = 4000) -> PlanningContext:
        summaries = "\n".join(f"[{p}] {s}" for p, s in self._phase_summaries.items())
        recent = self.get_findings()[-20:]
        context = f"Phase summaries:\n{summaries}\n\nRecent findings ({len(recent)}):\n" + json.dumps(recent, default=str)
        token_est = len(context.split())
        if token_est > max_tokens:
            context = context[: max_tokens * 5]
            token_est = max_tokens
        return PlanningContext(
            text=context,
            token_estimate=token_est,
            included_phases=list(self._phase_summaries.keys()),
        )

    def get_snapshot(self) -> MemorySnapshot:
        ctx = self.get_planning_context()
        return MemorySnapshot(
            operational=list(self._operational),
            recent_findings=self.get_findings()[-50:],
            phase_summaries=dict(self._phase_summaries),
            planning_context=ctx.text,
        )
