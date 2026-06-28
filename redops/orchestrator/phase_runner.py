# DEPRECATED: v0.1 — superseded by redops/core/execution_engine.py
# Do not import. Retained for reference only.

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable

try:
    from redops.models.phase_result import PhaseResult
    from redops.orchestrator.scope_gate import ScopeGate
    from redops.orchestrator.state_machine import EngagementStateMachine, KillChainPhase, PhaseState
except ImportError:
    from models.phase_result import PhaseResult
    from orchestrator.scope_gate import ScopeGate
    from orchestrator.state_machine import EngagementStateMachine, KillChainPhase, PhaseState


OperatorConfirm = Callable[[KillChainPhase], bool]


class PhaseRunner(ABC):
    phase: KillChainPhase

    def __init__(self, scope_gate: ScopeGate | None) -> None:
        self.scope_gate = scope_gate

    @abstractmethod
    def execute(self) -> PhaseResult:
        raise NotImplementedError

    def require_scope(self, target: str, port: int | None = None) -> None:
        if self.scope_gate is None:
            raise NotImplementedError("ScopeGate not initialized - cannot proceed.")
        self.scope_gate.check(target, port)

    def invoke_tool_stub(self, target: str, port: int | None = None) -> PhaseResult:
        self.require_scope(target, port)
        return PhaseResult(
            phase=self.phase.value,
            success=False,
            message="External tool adapters are implemented outside the orchestrator.",
        )


class NoopPhaseRunner(PhaseRunner):
    def __init__(self, phase: KillChainPhase, scope_gate: ScopeGate | None) -> None:
        super().__init__(scope_gate)
        self.phase = phase

    def execute(self) -> PhaseResult:
        return PhaseResult(phase=self.phase.value, success=True, message="Phase scaffold completed.")


class PhaseDispatchLoop:
    def __init__(
        self,
        state_machine: EngagementStateMachine,
        runners: dict[KillChainPhase, PhaseRunner],
        confirm_operator: OperatorConfirm | None = None,
    ) -> None:
        self.state_machine = state_machine
        self.runners = runners
        self.confirm_operator = confirm_operator or (lambda phase: False)

    def run(self, phases: Iterable[KillChainPhase] | None = None) -> list[PhaseResult]:
        results: list[PhaseResult] = []
        for phase in phases or KillChainPhase:
            if self.state_machine.require_operator_gate(phase):
                if not self.confirm_operator(phase):
                    self.state_machine.transition(phase, PhaseState.SKIPPED, actor="operator", message="Operator gate denied.")
                    break
                self.state_machine.mark_operator_approved(phase)
            self.state_machine.transition(phase, PhaseState.RUNNING)
            runner = self.runners.get(phase)
            if runner is None:
                result = PhaseResult(phase=phase.value, success=False, message="No runner registered for phase.")
                self.state_machine.transition(phase, PhaseState.FAILED, message=result.message)
                results.append(result)
                break
            try:
                result = runner.execute()
            except Exception as exc:
                result = PhaseResult(phase=phase.value, success=False, message=f"{exc.__class__.__name__}: {exc}")
            results.append(result)
            if result.success:
                self.state_machine.transition(phase, PhaseState.COMPLETE, message=result.message, data=result.data)
                continue
            self.state_machine.transition(phase, PhaseState.FAILED, message=result.message, data=result.data)
            break
        return results
