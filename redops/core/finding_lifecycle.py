from __future__ import annotations

import logging

from redops.core.events import (
    Event, FINDING_CREATED, FINDING_STATE_CHANGED,
)
from redops.models.finding import FindingState

logger = logging.getLogger(__name__)

TRANSITIONS: dict[str, list[str]] = {
    FindingState.CANDIDATE:  [FindingState.OBSERVED, FindingState.REJECTED],
    FindingState.OBSERVED:   [FindingState.VERIFIED, FindingState.REJECTED, FindingState.STALE],
    FindingState.VERIFIED:   [FindingState.REPORTABLE, FindingState.STALE],
    FindingState.REPORTABLE: [FindingState.STALE],
    FindingState.REJECTED:   [],          # terminal
    FindingState.STALE:      [FindingState.OBSERVED],
}


class InvalidTransition(ValueError):
    pass


class FindingLifecycle:
    """Sole owner of all finding state transitions. No other component writes finding.state."""

    def __init__(self, event_bus, memory_manager, relation_store=None) -> None:
        self._bus = event_bus
        self._memory = memory_manager
        self._relations = relation_store  # optional kernel RelationStore for trust-score corroboration
        self._bus.subscribe(FINDING_CREATED, self._on_finding_created)

    def _on_finding_created(self, event: Event) -> None:
        finding_id = event.payload.get("finding_id")
        if not finding_id:
            return
        finding = self._memory.get_finding(finding_id)
        if finding:
            self._evaluate_promotions(finding)

    def _evaluate_promotions(self, finding) -> None:
        """Deterministic promotion rules. No LLM ownership. No planner involvement."""
        if finding.state == FindingState.OBSERVED:
            # Rule 1: 2+ different tools corroborate same finding type on same target
            same = self._memory.get_findings(filters={
                "type": finding.type,
                "target": finding.target,
            })
            sources = {
                f.producing_tool for f in same
                if isinstance(f, object) and hasattr(f, "producing_tool")
                and f.producing_tool and f.state in (FindingState.OBSERVED, FindingState.VERIFIED)
            }
            if len(sources) >= 2:
                # If RelationStore is wired, record corroboration edges and bump trust scores
                if self._relations:
                    for other in same:
                        other_id = getattr(other, "finding_id", None) or getattr(other, "id", None)
                        my_id = getattr(finding, "finding_id", None) or getattr(finding, "id", None)
                        if other_id and my_id and other_id != my_id:
                            self._relations.add_corroboration(my_id, other_id, source="lifecycle")
                self.transition(
                    finding,
                    FindingState.VERIFIED,
                    f"Corroborated by {sorted(sources)}",
                    actor="lifecycle",
                )
                return

            # Rule 2: local LLM confidence > 0.85
            if getattr(finding, "llm_confidence", 0.0) > 0.85:
                self.transition(
                    finding,
                    FindingState.VERIFIED,
                    f"LLM confidence {finding.llm_confidence:.2f}",
                    actor="lifecycle",
                )
                return

        if finding.state == FindingState.VERIFIED:
            # Rule 3: CVE match with CVSS >= 7.0 and non-empty evidence
            cvss = getattr(finding, "cvss_score", 0.0) or 0.0
            has_evidence = bool(finding.evidence or getattr(finding, "evidence_text", ""))
            if cvss >= 7.0 and has_evidence:
                self.transition(
                    finding,
                    FindingState.REPORTABLE,
                    f"CVE CVSS {cvss:.1f} + evidence present",
                    actor="lifecycle",
                )

    def transition(self, finding, to_state: str, reason: str, actor: str = "lifecycle") -> None:
        from_state = finding.state
        allowed = TRANSITIONS.get(from_state, [])
        if to_state not in allowed:
            raise InvalidTransition(
                f"finding {finding.finding_id}: {from_state} → {to_state} not allowed"
            )
        finding.state = to_state
        self._memory.write_finding(finding)
        self._bus.publish(Event(
            type=FINDING_STATE_CHANGED,
            engagement_id=finding.engagement_id,
            publisher="finding_lifecycle",
            payload={
                "finding_id": finding.finding_id,
                "from_state": from_state,
                "to_state": to_state,
                "reason": reason,
                "actor": actor,
            },
        ))
        logger.info(
            "finding state changed",
            extra={
                "finding_id": finding.finding_id,
                "from": from_state,
                "to": to_state,
                "reason": reason,
            },
        )

    def operator_promote(self, finding, actor: str = "operator") -> None:
        """Operator explicitly promotes a finding to REPORTABLE."""
        if finding.state in (FindingState.VERIFIED, FindingState.OBSERVED):
            self.transition(finding, FindingState.REPORTABLE, "Operator promoted", actor=actor)

    def operator_reject(self, finding, reason: str = "", actor: str = "operator") -> None:
        """Operator marks a finding as REJECTED."""
        if finding.state not in (FindingState.REJECTED,):
            self.transition(finding, FindingState.REJECTED, reason or "Operator rejected", actor=actor)

    def mark_stale(self, finding, actor: str = "lifecycle") -> None:
        """Mark a finding as STALE when a re-scan returns no matching result."""
        if finding.state not in (FindingState.REJECTED,):
            try:
                self.transition(finding, FindingState.STALE, "Re-scan returned no match", actor=actor)
            except InvalidTransition:
                pass
