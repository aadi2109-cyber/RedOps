"""
provenance.py — reconstruct an engagement's operation timeline from the replay log and
evidence store.

``build_timeline`` returns operations in execution order. Each carries its capability,
tool, target, status and the findings it produced, and each finding lists its evidence
records with a flag saying whether the stored record still matches its integrity hash.
"""
from __future__ import annotations

from redops.kernel.evidence import OPERATION_FACT_PREFIX, EvidenceStore, compute_hash
from redops.kernel.replay import ReplayLog


def build_timeline(replay: ReplayLog, evidence: EvidenceStore | None, engagement_id: str) -> list[dict]:
    timeline: list[dict] = []
    for index, op in enumerate(replay.get_sequence(engagement_id)):
        records = evidence.get_by_operation(op.operation_id) if evidence is not None else []
        by_fact: dict[str, list] = {}
        for ev in records:
            by_fact.setdefault(ev.fact_id, []).append(ev)

        def view(ev):
            return {"evidence_id": ev.id, "sha256": ev.sha256,
                    "verified": bool(ev.sha256 and compute_hash(ev) == ev.sha256)}

        timeline.append({
            "sequence": index,
            "operation_id": op.operation_id,
            "timestamp": op.timestamp,
            "capability": op.capability_id,
            "tool": op.tool,
            "target": op.target,
            "status": op.status,
            "duration_ms": op.duration_ms,
            "raw_output": [view(e) for e in by_fact.get(f"{OPERATION_FACT_PREFIX}{op.operation_id}", [])],
            "findings": [
                {"finding_id": fid, "evidence": [view(e) for e in by_fact.get(fid, [])]}
                for fid in op.fact_ids
            ],
        })
    return timeline
