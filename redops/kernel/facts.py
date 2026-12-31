"""
FactStore — the kernel's central knowledge store.

Drop-in replacement for MemoryManager, extended with:
- trust_score per fact (0.0-1.0)
- k_facts table alongside mm_findings (backward compat: mm_findings stays)
- get_facts_by_trust(min_score) for evidence-gated lifecycle queries
"""
from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from redops.kernel.context import build as build_context, collapse
from redops.llm.tokens import TokenCounter

# Findings carry target-controlled text (service banners, HTML form field names,
# discovered URLs). That text is rendered into LLM planning prompts, so it is an
# untrusted-input surface for prompt injection. This strips anything that could
# forge a new prompt line or break out of the untrusted-data fence, and bounds
# length so a single field can't dominate the context budget.
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
# Characters a person cannot see but a model reads: C1 controls (U+0085 is left to the
# whitespace collapse), soft hyphen, Arabic letter mark, Mongolian free variation selectors,
# zero-width and direction marks, bidi embeddings/isolates, invisible operators, variation
# selectors, the BOM, and the whole Unicode tag block with the variation selector supplement.
# They can spell hidden instructions inside a banner, page or form field. Removed, not spaced,
# so a word split by one stays one word.
_INVISIBLE_RE = re.compile(
    "[\u0080-\u0084\u0086-\u009f\u00ad\u061c\u180b-\u180f\u200b-\u200f"
    "\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff\U000e0000-\U000e0fff]"
)
_FENCE_MARKER = "UNTRUSTED OBSERVED DATA"


def sanitize_untrusted(text, max_len: int = 200) -> str:
    if not isinstance(text, str):
        text = str(text)
    text = _CONTROL_RE.sub(" ", text)        # kill newlines / control chars
    text = _INVISIBLE_RE.sub("", text)       # hidden Unicode (tags, zero-width, bidi, ...)
    text = text.replace(_FENCE_MARKER, "[redacted-marker]")  # no fence spoofing
    text = re.sub(r"\s+", " ", text).strip()  # collapse whitespace
    if len(text) > max_len:
        text = text[:max_len] + "…"
    return text


class _DictNamespace:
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


# --- DDL ---

_DDL = [
    """CREATE TABLE IF NOT EXISTS mm_findings (
        id TEXT PRIMARY KEY,
        phase TEXT,
        data_json TEXT,
        timestamp TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS mm_phase_results (
        phase TEXT PRIMARY KEY,
        data_json TEXT,
        timestamp TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS mm_operator_notes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        note TEXT,
        timestamp TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS mm_graph_state (
        id INTEGER PRIMARY KEY,
        data_json TEXT,
        timestamp TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS mm_phase_summaries (
        phase TEXT PRIMARY KEY,
        summary TEXT,
        timestamp TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS mm_capability_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        capability_id TEXT,
        engagement_id TEXT,
        status TEXT,
        timestamp TEXT
    )""",
    # Kernel-native facts table with trust_score
    """CREATE TABLE IF NOT EXISTS k_facts (
        id TEXT PRIMARY KEY,
        engagement_id TEXT,
        fact_type TEXT,
        phase TEXT,
        trust_score REAL DEFAULT 0.2,
        data_json TEXT,
        timestamp TEXT
    )""",
]


class FactStore:
    """
    Central knowledge store. Backward-compatible with MemoryManager.
    New kernel code should use k_facts via add_fact() / get_facts().
    Legacy adapters use write_finding() / get_findings() which still work.
    """

    def __init__(self, db_path: str = ":memory:") -> None:
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        for ddl in _DDL:
            self._conn.execute(ddl)
        self._conn.commit()
        self._operational: list[Observation] = []
        self._phase_summaries: dict[str, str] = {}

    def close(self) -> None:
        try:
            self._conn.close()
        except sqlite3.Error:
            pass

    @property
    def connection(self) -> sqlite3.Connection:
        """The shared connection: evidence and replay tables live in the same database."""
        return self._conn

    # ── Kernel-native API ──────────────────────────────────────────────────

    def add_fact(
        self,
        fact_id: str,
        engagement_id: str,
        fact_type: str,
        phase: str,
        data: dict,
        trust_score: float = 0.2,
    ) -> None:
        """Store a fact in k_facts with trust_score."""
        self._conn.execute(
            "INSERT OR REPLACE INTO k_facts (id, engagement_id, fact_type, phase, trust_score, data_json, timestamp) "
            "VALUES (?,?,?,?,?,?,?)",
            (fact_id, engagement_id, fact_type, phase, trust_score,
             json.dumps(data, default=str), datetime.now(timezone.utc).isoformat()),
        )
        self._conn.commit()

    def get_facts(
        self,
        engagement_id: str | None = None,
        fact_type: str | None = None,
        min_trust: float = 0.0,
    ) -> list[_DictNamespace]:
        """Return facts from k_facts filtered by engagement, type, and minimum trust."""
        rows = self._conn.execute("SELECT data_json, trust_score FROM k_facts").fetchall()
        results = []
        for data_json, ts in rows:
            d = json.loads(data_json)
            d["_trust_score"] = ts
            results.append(d)
        if engagement_id:
            results = [r for r in results if r.get("engagement_id") == engagement_id]
        if fact_type:
            results = [r for r in results if r.get("type") == fact_type or r.get("fact_type") == fact_type]
        if min_trust > 0.0:
            results = [r for r in results if r.get("_trust_score", 0.0) >= min_trust]
        return [_DictNamespace(r) for r in results]

    def update_trust_score(self, fact_id: str, trust_score: float) -> None:
        """Update the trust score of a fact in k_facts."""
        trust_score = min(1.0, max(0.0, trust_score))
        self._conn.execute(
            "UPDATE k_facts SET trust_score=? WHERE id=?",
            (trust_score, fact_id),
        )
        self._conn.commit()

    def get_trust_score(self, fact_id: str) -> float:
        row = self._conn.execute(
            "SELECT trust_score FROM k_facts WHERE id=?", (fact_id,)
        ).fetchone()
        return row[0] if row else 0.0

    # ── Legacy MemoryManager API (unchanged signatures) ───────────────────

    def on_event(self, event) -> None:
        from redops.core.events import (
            FINDING_CREATED, HOST_DISCOVERED, MEMORY_UPDATED,
            PHASE_COMPLETED, PORT_MAP_UPDATED,
        )
        if event.type == FINDING_CREATED:
            # The engine publishes {"finding_id", "finding": {...}}; persist the finding
            # itself (with its provenance stamp), not the wrapper.
            inner = event.payload.get("finding")
            if isinstance(inner, dict):
                inner = {**inner}
                inner.setdefault("finding_id", event.payload.get("finding_id"))
                self.write_finding(inner)
            else:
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

    def write_observation(self, obs: Observation) -> None:
        self._operational.append(obs)

    def flush_operational(self) -> list[Observation]:
        obs = list(self._operational)
        self._operational.clear()
        return obs

    def write_finding(self, finding: dict | object) -> str:
        data = finding if isinstance(finding, dict) else vars(finding)
        fid = str(data.get("finding_id") or data.get("id") or "")
        self._conn.execute(
            "INSERT OR REPLACE INTO mm_findings (id, phase, data_json, timestamp) VALUES (?,?,?,?)",
            (fid, data.get("phase", ""), json.dumps(data, default=str),
             datetime.now(timezone.utc).isoformat()),
        )
        # Mirror into k_facts with default trust_score=0.2
        fact_type = data.get("type", "")
        eng_id = data.get("engagement_id", "")
        self._conn.execute(
            "INSERT OR REPLACE INTO k_facts (id, engagement_id, fact_type, phase, trust_score, data_json, timestamp) "
            "VALUES (?,?,?,?,?,?,?)",
            (fid, eng_id, fact_type, data.get("phase", ""), 0.2,
             json.dumps(data, default=str), datetime.now(timezone.utc).isoformat()),
        )
        self._conn.commit()
        return fid

    def get_finding(self, finding_id: str) -> object | None:
        row = self._conn.execute(
            "SELECT data_json FROM mm_findings WHERE id=?", (finding_id,)
        ).fetchone()
        if not row:
            return None
        return _DictNamespace(json.loads(row[0]))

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
        self._conn.execute(
            "INSERT INTO mm_capability_runs (capability_id, engagement_id, status, timestamp) VALUES (?,?,?,?)",
            (capability_id, engagement_id, status, datetime.now(timezone.utc).isoformat()),
        )
        self._conn.commit()

    def get_completed_capabilities(self, engagement_id: str) -> list[str]:
        rows = self._conn.execute(
            "SELECT DISTINCT capability_id FROM mm_capability_runs "
            "WHERE engagement_id=? AND status IN ('success', 'zero_results', 'partial')",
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

    def lookup_cve(self, cve_id: str) -> dict | None:
        return None

    def lookup_technique(self, mitre_id: str) -> dict | None:
        return None

    def get_tool_capability_meta(self, capability: str) -> list[dict]:
        return []

    def update_phase_summary(self, phase: str, summary: str) -> None:
        self._phase_summaries[phase] = summary
        self._conn.execute(
            "INSERT OR REPLACE INTO mm_phase_summaries (phase, summary, timestamp) VALUES (?,?,?)",
            (phase, summary, datetime.now(timezone.utc).isoformat()),
        )
        self._conn.commit()

    def get_capability_run_history(self, engagement_id: str | None = None) -> dict[str, list[str]]:
        if engagement_id:
            rows = self._conn.execute(
                "SELECT capability_id, status FROM mm_capability_runs WHERE engagement_id=? ORDER BY id",
                (engagement_id,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT capability_id, status FROM mm_capability_runs ORDER BY id"
            ).fetchall()
        result: dict[str, list[str]] = {}
        for cap_id, status in rows:
            result.setdefault(cap_id, []).append(status)
        return result

    @staticmethod
    def _citable_ref(f) -> str:
        """The short id the model may cite: a tool-produced finding's, never a model suggestion's."""
        if (getattr(f, "type", "") or "") == "model_suggestion":
            return ""
        return str(getattr(f, "finding_id", "") or "")[:8]

    def _compact_finding(self, ftype: str, f) -> str:
        ev = getattr(f, "evidence", {}) or {}
        if isinstance(ev, str):
            try:
                ev = json.loads(ev)
            except Exception:
                ev = {}
        target = getattr(f, "target", "") or ""
        title = getattr(f, "title", "") or ""

        if ftype == "open_port":
            port = ev.get("port") or getattr(f, "port", "")
            proto = ev.get("protocol", "tcp")
            svc = ev.get("service", "")
            ver = ev.get("version", "")
            return f"{target}:{port}/{proto} {svc} {ver}".strip()

        if ftype == "web_path":
            url = ev.get("url") or target
            code = ev.get("status_code", "")
            method = ev.get("method", "")
            return f"{url} ({code}) {method}".strip(" ()")

        if ftype in ("web_form", "web_param"):
            url = ev.get("url") or target
            params = ev.get("params", [])
            method = ev.get("method", "")
            param_str = ",".join(str(p) for p in params[:8]) if params else ""
            return f"{url} [{method}] params=[{param_str}]".strip()

        if ftype == "vulnerability":
            sev = getattr(f, "severity", "")
            owasp = ev.get("owasp", "")
            check = ev.get("check", "")
            return f"{target} {title} severity={sev} owasp={owasp} check={check}".strip()

        if ftype in ("dns_record", "dns_resolution", "subdomain"):
            value = getattr(f, "value", "") or target
            ip = ev.get("ip", ev.get("address", ""))
            return f"{value} → {ip}" if ip else value

        return title or target

    def get_planning_context(
        self, max_tokens: int = 4000, engagement_id: str | None = None, *,
        focus_types: Iterable[str] = (), recent_actions: Sequence[str] = (),
        earlier_objectives: Sequence[str] = (), counter: TokenCounter | None = None,
        finding_refs: bool = False,
    ) -> PlanningContext:
        """The text the agent's model reads about this engagement, within ``max_tokens``.

        ``focus_types`` are finding types the current objective can produce (shown first and with
        more lines), ``recent_actions`` the agent's last few actions with their results and
        ``earlier_objectives`` how the objectives before this one ended. The last two are
        engine-written but may carry tool text, so they are sanitized here. ``finding_refs`` shows a short
        ``#id`` beside each line the model may cite as evidence (tool-produced findings only). See kernel/context.py.
        """
        # Scope to one engagement: findings from earlier targets must not steer the LLM.
        runs = self.get_capability_run_history(engagement_id=engagement_id)
        completed = [c for c, statuses in runs.items() if "success" in statuses]
        partial = [c for c, statuses in runs.items() if "partial" in statuses and c not in completed]
        zero = [c for c, statuses in runs.items() if statuses and all(s == "zero_results" for s in statuses)]
        usable = ("success", "zero_results", "partial")
        # A capability whose every run ended in a failure/block (error, timeout,
        # capability_unavailable, scope_blocked, ...), with the latest status shown.
        failed = [f"{c} ({statuses[-1]})" for c, statuses in runs.items()
                  if statuses and not any(s in usable for s in statuses)]

        cap_lines = []
        if completed:
            cap_lines.append(f"  COMPLETED: {', '.join(completed)}")
        if partial:
            cap_lines.append(f"  PARTIAL (some operations failed; coverage incomplete): {', '.join(partial)}")
        if zero:
            cap_lines.append(f"  ZERO RESULTS: {', '.join(zero)}")
        if failed:
            cap_lines.append(f"  FAILED OR BLOCKED: {', '.join(failed)}")
        cap_section = "\n".join(cap_lines) if cap_lines else "  (none yet)"

        all_findings = self.get_findings(engagement_id=engagement_id)
        grouped = collapse(
            all_findings, self._compact_finding, sanitize_untrusted,
            # ftype is a controlled vocabulary; the finding-derived line is not.
            lambda ftype: sanitize_untrusted(ftype, max_len=40),
            ref_for=self._citable_ref if finding_refs else None,
        )

        head = f"CAPABILITY RUNS:\n{cap_section}\n"
        if self._phase_summaries:
            summary_lines = "\n".join(f"  {k}: {v}" for k, v in self._phase_summaries.items())
            head += f"\nCAPABILITY SUMMARIES:\n{summary_lines}\n"
        if earlier_objectives:
            lines = "\n".join(f"  {sanitize_untrusted(o, 300)}" for o in list(earlier_objectives)[-5:])
            head += f"\nEARLIER OBJECTIVES:\n{lines}\n"
        if recent_actions:
            lines = "\n".join(f"  {sanitize_untrusted(a, 300)}" for a in list(recent_actions)[-3:][::-1])
            head += f"\nRECENT ACTIONS (newest first):\n{lines}\n"
        head += "\n"

        # The ATTACK SURFACE block is fenced and labelled untrusted so the model treats it strictly
        # as data. Everything above the fence is engine-authored. A cut drops whole finding lines,
        # never the fence: a lost END marker would leave untrusted text unfenced.
        built = build_context(
            head=head, findings_total=len(all_findings), grouped=grouped, focus_types=focus_types,
            budget_tokens=max_tokens, fence_marker=_FENCE_MARKER, counter=counter,
        )
        return PlanningContext(
            text=built.text,
            token_estimate=built.token_estimate,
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
