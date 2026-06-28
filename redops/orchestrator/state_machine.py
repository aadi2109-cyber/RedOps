# DEPRECATED: v0.1 — superseded by redops/core/execution_graph.py
# Do not import. Retained for reference only.

from __future__ import annotations

import json
from enum import Enum
from uuid import uuid4

try:
    from redops.models.engagement import EngagementRecord
    from redops.models.phase_result import PhaseExecutionRecord
    from redops.orchestrator.operator_log import OperatorLog
except ImportError:
    from models.engagement import EngagementRecord
    from models.phase_result import PhaseExecutionRecord
    from orchestrator.operator_log import OperatorLog


class KillChainPhase(str, Enum):
    RECONNAISSANCE = "reconnaissance"
    ENUMERATION = "enumeration"
    VULNERABILITY_ANALYSIS = "vulnerability_analysis"
    EXPLOITATION = "exploitation"
    POST_EXPLOITATION = "post_exploitation"
    REPORTING = "reporting"


class PhaseState(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETE = "COMPLETE"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"


class InvalidTransition(RuntimeError):
    """Raised when a phase state transition is not legal."""


class EngagementStateMachine:
    allowed_transitions = {
        PhaseState.PENDING: {PhaseState.RUNNING, PhaseState.SKIPPED},
        PhaseState.RUNNING: {PhaseState.COMPLETE, PhaseState.FAILED, PhaseState.SKIPPED},
        PhaseState.FAILED: {PhaseState.SKIPPED, PhaseState.RUNNING},
        PhaseState.SKIPPED: set(),
        PhaseState.COMPLETE: set(),
    }

    def __init__(self, engagement: EngagementRecord, operator_log: OperatorLog) -> None:
        self.engagement = engagement
        self.operator_log = operator_log
        self.phase_states: dict[KillChainPhase, PhaseState] = {
            phase: PhaseState.PENDING for phase in KillChainPhase
        }
        self.gate_required: dict[KillChainPhase, bool] = {
            KillChainPhase.RECONNAISSANCE: False,
            KillChainPhase.ENUMERATION: False,
            KillChainPhase.VULNERABILITY_ANALYSIS: True,
            KillChainPhase.EXPLOITATION: True,
            KillChainPhase.POST_EXPLOITATION: True,
            KillChainPhase.REPORTING: False,
        }

    def transition(
        self,
        phase: KillChainPhase,
        to_state: PhaseState,
        actor: str = "agent",
        message: str = "",
        data: dict | None = None,
    ) -> None:
        from_state = self.phase_states[phase]
        if to_state not in self.allowed_transitions[from_state]:
            raise InvalidTransition(f"{phase.value}: {from_state.value} -> {to_state.value} is not allowed.")
        self.phase_states[phase] = to_state
        self.engagement.current_phase = phase.value
        self.engagement.status = to_state.value.lower()
        self.engagement.save()
        PhaseExecutionRecord.create(
            execution_id=str(uuid4()),
            engagement=self.engagement,
            phase=phase.value,
            from_state=from_state.value,
            to_state=to_state.value,
            actor=actor,
            message=message,
            data_json=json.dumps(data or {}, sort_keys=True),
        )
        self.operator_log.emit(
            "phase.state_transition",
            phase=phase.value,
            from_state=from_state.value,
            to_state=to_state.value,
            actor=actor,
        )

    def require_operator_gate(self, phase: KillChainPhase) -> bool:
        return self.gate_required.get(phase, False)

    def mark_operator_approved(self, phase: KillChainPhase) -> None:
        self.operator_log.emit(
            "phase.operator_gate_approved",
            phase=phase.value,
            from_state=self.phase_states[phase].value,
            to_state=self.phase_states[phase].value,
            actor="operator",
        )
