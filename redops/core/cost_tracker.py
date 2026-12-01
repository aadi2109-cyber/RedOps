from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import uuid4


@dataclass
class LLMCallRecord:
    engagement_id: str
    phase: str
    task_type: str
    provider: str
    model: str
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    latency_ms: int
    estimated_cost_usd: float
    routing_reason: str
    id: str = ""
    cache_hit: bool = False
    timestamp: datetime = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if not self.id:
            self.id = str(uuid4())
        if self.timestamp is None:
            self.timestamp = datetime.now(timezone.utc)


@dataclass
class CostSummary:
    total_cost_usd: float
    total_calls: int
    local_calls: int
    cloud_calls: int
    total_tokens: int
    avg_latency_ms: float


_CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS llm_call_records (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    phase TEXT NOT NULL,
    task_type TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    prompt_tokens INTEGER NOT NULL,
    completion_tokens INTEGER NOT NULL,
    total_tokens INTEGER NOT NULL,
    latency_ms INTEGER NOT NULL,
    estimated_cost_usd REAL NOT NULL,
    cache_hit INTEGER NOT NULL DEFAULT 0,
    routing_reason TEXT NOT NULL,
    timestamp TEXT NOT NULL
)
"""


class CostTracker:
    def __init__(self, db_path: str) -> None:
        self._db_path = db_path
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute(_CREATE_TABLE)
        self._conn.commit()

    def on_event(self, event) -> None:
        from redops.core.events import LLM_COMPLETED
        if event.type != LLM_COMPLETED:
            return
        p = event.payload
        rec = LLMCallRecord(
            engagement_id=event.engagement_id,
            phase=p.get("phase", ""),
            task_type=p.get("task_type", ""),
            provider=p.get("provider", ""),
            model=p.get("model", ""),
            prompt_tokens=int(p.get("prompt_tokens", 0)),
            completion_tokens=int(p.get("completion_tokens", 0)),
            total_tokens=int(p.get("total_tokens", 0)),
            latency_ms=int(p.get("latency_ms", 0)),
            estimated_cost_usd=float(p.get("estimated_cost_usd", 0.0)),
            cache_hit=bool(p.get("cache_hit", False)),
            routing_reason=str(p.get("routing_reason", "")),
        )
        self.record(rec)

    def record(self, record: LLMCallRecord) -> None:
        self._conn.execute(
            """INSERT OR REPLACE INTO llm_call_records
               (id, engagement_id, phase, task_type, provider, model,
                prompt_tokens, completion_tokens, total_tokens, latency_ms,
                estimated_cost_usd, cache_hit, routing_reason, timestamp)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                record.id, record.engagement_id, record.phase, record.task_type,
                record.provider, record.model, record.prompt_tokens,
                record.completion_tokens, record.total_tokens, record.latency_ms,
                record.estimated_cost_usd, int(record.cache_hit),
                record.routing_reason, record.timestamp.isoformat(),
            ),
        )
        self._conn.commit()

    def _query_summary(self, where: str, params: tuple) -> CostSummary:
        row = self._conn.execute(
            f"""SELECT
                COALESCE(SUM(estimated_cost_usd),0),
                COUNT(*),
                COALESCE(SUM(CASE WHEN provider='ollama' THEN 1 ELSE 0 END),0),
                COALESCE(SUM(CASE WHEN provider='anthropic' THEN 1 ELSE 0 END),0),
                COALESCE(SUM(total_tokens),0),
                COALESCE(AVG(latency_ms),0)
            FROM llm_call_records WHERE {where}""",
            params,
        ).fetchone()
        return CostSummary(
            total_cost_usd=row[0],
            total_calls=row[1],
            local_calls=row[2],
            cloud_calls=row[3],
            total_tokens=row[4],
            avg_latency_ms=row[5],
        )

    def get_engagement_total(self, engagement_id: str) -> CostSummary:
        return self._query_summary("engagement_id=?", (engagement_id,))

    def get_phase_total(self, engagement_id: str, phase: str) -> CostSummary:
        return self._query_summary("engagement_id=? AND phase=?", (engagement_id, phase))

    def get_model_breakdown(self, engagement_id: str) -> dict[str, CostSummary]:
        models = [r[0] for r in self._conn.execute(
            "SELECT DISTINCT model FROM llm_call_records WHERE engagement_id=?", (engagement_id,)
        ).fetchall()]
        return {
            m: self._query_summary("engagement_id=? AND model=?", (engagement_id, m))
            for m in models
        }

    def close(self) -> None:
        try:
            self._conn.close()
        except sqlite3.Error:
            pass
