from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from uuid import uuid4


@dataclass
class GraphNode:
    phase: str
    target: str
    id: str = field(default_factory=lambda: str(uuid4()))
    status: str = "PENDING"  # PENDING | RUNNING | COMPLETE | FAILED | SKIPPED
    parent_node_id: str | None = None
    trigger_event: str | None = None
    finding_ids: list[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: datetime | None = None


class ExecutionGraph:
    def __init__(self) -> None:
        self._nodes: dict[str, GraphNode] = {}

    def add_node(self, node: GraphNode) -> None:
        self._nodes[node.id] = node

    def get_node(self, node_id: str) -> GraphNode | None:
        return self._nodes.get(node_id)

    def update_status(self, node_id: str, status: str) -> None:
        node = self._nodes.get(node_id)
        if node:
            node.status = status
            if status in ("COMPLETE", "FAILED", "SKIPPED"):
                node.completed_at = datetime.now(timezone.utc)

    def get_nodes_by_phase(self, phase: str) -> list[GraphNode]:
        return [n for n in self._nodes.values() if n.phase == phase]

    def get_pending_nodes(self) -> list[GraphNode]:
        return [n for n in self._nodes.values() if n.status == "PENDING"]

    def is_complete(self) -> bool:
        return all(
            n.status in ("COMPLETE", "FAILED", "SKIPPED")
            for n in self._nodes.values()
        )

    def to_dict(self) -> dict:
        return {
            node_id: {
                "id": node.id,
                "phase": node.phase,
                "target": node.target,
                "status": node.status,
                "parent_node_id": node.parent_node_id,
                "trigger_event": node.trigger_event,
                "finding_ids": node.finding_ids,
                "created_at": node.created_at.isoformat(),
                "completed_at": node.completed_at.isoformat() if node.completed_at else None,
            }
            for node_id, node in self._nodes.items()
        }
