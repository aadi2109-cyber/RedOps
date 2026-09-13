"""
Ledger — append-only JSONL audit trail for all kernel operations.

Extends the original OperatorLog with:
- operation_id per tool run (links Evidence back to the operation that produced it)
- emit_evidence_link() to record fact provenance
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

import structlog

structlog.configure(
    processors=[
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.processors.add_log_level,
        structlog.processors.JSONRenderer(),
    ],
    wrapper_class=structlog.make_filtering_bound_logger(20),
    cache_logger_on_first_use=True,
)


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


class Ledger:
    """Append-only structured audit log. One JSONL line per event."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._logger = structlog.get_logger("redops.ledger")

    def emit(self, event: str, operation_id: str | None = None, **fields: Any) -> None:
        payload = {
            "event": event,
            "timestamp": _utc(),
            "operation_id": operation_id or "",
            **fields,
        }
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, sort_keys=True) + "\n")
        self._logger.info(event, **fields)

    def new_operation_id(self) -> str:
        return uuid4().hex

    def emit_evidence_link(self, operation_id: str, fact_ids: list[str], tool: str = "") -> None:
        """Record which facts were produced by a given operation."""
        self.emit(
            "evidence_linked",
            operation_id=operation_id,
            fact_ids=fact_ids,
            tool=tool,
        )

    def emit_gate(self, engagement_id: str, gate_name: str, status: str, actor: str = "") -> None:
        self.emit(
            "gate_decision",
            engagement_id=engagement_id,
            gate=gate_name,
            status=status,
            actor=actor,
        )


# Backward-compat alias — existing code that imports OperatorLog from here still works
OperatorLog = Ledger
