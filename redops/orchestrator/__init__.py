from __future__ import annotations

import logging
from uuid import uuid4

from redops.core.event_bus import EventBus
from redops.core.events import (
    ALL_EVENT_TYPES,
    FAILURE_ESCALATED,
    FINDING_CREATED,
    GATE_REQUIRED,
    GOAL_ACHIEVED,
    GOAL_UNACHIEVED,
    OBJECTIVE_COMPLETED,
    OBJECTIVE_FAILED,
    OBJECTIVE_STARTED,
    OPERATOR_ABORTED,
    OPERATOR_APPROVED,
    OPERATOR_DECLINED,
    OPERATOR_GUIDED,
    OPERATOR_PIVOTED,
    Event,
)
from redops.core.execution_engine import ExecutionEngine
from redops.core.finding_lifecycle import FindingLifecycle
from redops.core.llm_router import LLMRouter
from redops.core.memory_manager import MemoryManager
from redops.core.opsec import get_policy, tighten
from redops.core.planner import Planner
from redops.core.plugin_registry import PluginRegistry
from redops.core.policy import GateKeeper
from redops.core.scope_gate import ScopeGate
from redops.core.target import detect_target_type
from redops.core.tool_discovery import ToolDiscovery
from redops.core.decision_engine import DecisionEngine
from redops.models.engagement import Engagement
from redops.models.goal import Goal
from redops.models.objective import MissionObjective, ObjectiveTemplate
from redops.orchestrator.workflow_engine import WorkflowEngine
from redops.runbooks.library import OBJECTIVE_TEMPLATE_MAP, get_runbook

logger = logging.getLogger(__name__)


class RedOpsOrchestrator:
    """
    Coordinator only. Manages goal + objectives, handles gates, checks success conditions,
    handles failure escalation.

    Must NOT: select tools, decide capability order, call adapters, plan tasks.
    """

    def __init__(
        self,
        settings,
        scope_gate: ScopeGate | None = None,
        audit_logger=None,
        runbook_id: str = "full-pentest",
        goal: Goal | None = None,
        target: str = "",
    ) -> None:
        self._settings    = settings
        self._audit       = audit_logger

        self.event_bus    = EventBus.get_instance()
        from redops.persistence import KERNEL, store_path
        self.memory_manager = MemoryManager(db_path=store_path(settings, KERNEL))
        self.plugin_registry = PluginRegistry.get_instance()

        # Trigger adapter self-registration first (they default to installed=True)
        import redops.adapters.registry  # noqa: F401

        # Then run tool discovery and correct installed flags
        discovery = ToolDiscovery()
        presence = discovery.scan()
        discovery.print_inventory(presence)
        self._tool_inventory = presence
        for tool_id, pres in presence.items():
            self.plugin_registry.set_installed(tool_id, pres.installed)

        from redops.core.budget import BudgetService
        self.budget = BudgetService.from_settings(settings, self.event_bus)
        self.llm_router = LLMRouter(settings, self.event_bus, budget=self.budget)
        self.scope_gate = scope_gate or ScopeGate.__new__(ScopeGate)

        # Runbook
        self._runbook = get_runbook(runbook_id)

        self.gatekeeper = GateKeeper(self.event_bus)
        # Questions an adapter asks the operator mid-run (e.g. a silent proxy capture).
        from redops.core.operator_input import OperatorInputBroker
        self.operator_input = OperatorInputBroker(self.event_bus, audit=audit_logger)
        # Evidence + replay share the fact store's database and connection.
        from redops.kernel.evidence import EvidenceStore
        from redops.kernel.replay import ReplayLog
        self.evidence_store = EvidenceStore(self.memory_manager.connection)
        self.replay_log = ReplayLog(self.memory_manager.connection)
        self.execution_engine = ExecutionEngine(
            self.scope_gate, self.plugin_registry, self.event_bus, self._runbook,
            memory_manager=self.memory_manager, gatekeeper=self.gatekeeper,
            ledger=audit_logger,
            evidence_store=self.evidence_store, replay_log=self.replay_log,
            operator_input=self.operator_input,
        )

        # Decision Engine (Laya + Cloud): Laya runs against the local Ollama
        # instance — it's the cheap, fast "System 1" calibrated check, not the
        # cloud model used for heavier reasoning. Both providers come from
        # LLMRouter, the one seam that knows how to build a provider from settings.
        # With the LLM switched off nothing below gets a router or a provider: every consumer
        # already falls back to its deterministic path when its router is None.
        self.llm_enabled = bool(getattr(settings, "llm_enabled", True))
        self.agent_router = self.llm_router if self.llm_enabled else None
        self.decision_engine = DecisionEngine(
            cloud_provider=self.llm_router.get_provider("CLOUD"),
            decision_provider=self.llm_router.get_provider("DECISION"),
            cloud_model=getattr(settings, "cloud_model", "gpt-oss:20b-cloud"),
            decision_model=getattr(settings, "local_reasoning_model", "llama3.1:latest"),
        ) if self.llm_enabled else None

        self.planner = Planner(
            self.plugin_registry, self.memory_manager, self.agent_router,
            self._runbook, self.event_bus,
            decision_engine=self.decision_engine,
        )
        # Kernel workflow engine — LLM-driven goal decomposition
        self.workflow_engine = WorkflowEngine(self.agent_router, settings)

        # Goal + engagement
        self.goal = goal
        self.target = target
        self.target_type = detect_target_type(target) if target else None
        self.objectives: list[MissionObjective] = []
        self._active_objective_idx: int = 0
        self._aborted = False
        self._operator_notes: list[str] = []

        # Wire events
        for event_type in ALL_EVENT_TYPES:
            self.event_bus.subscribe(event_type, self.memory_manager.on_event)
            if audit_logger and hasattr(audit_logger, "on_event"):
                self.event_bus.subscribe(event_type, audit_logger.on_event)

        # After the memory subscription above: the bus calls handlers in subscription order,
        # and the lifecycle looks the finding up, so it must already be stored.
        from redops.kernel.relations import RelationStore
        self.relation_store = RelationStore(self.memory_manager.connection)
        self.relation_store.bind_fact_store(self.memory_manager)
        self.lifecycle = FindingLifecycle(self.event_bus, self.memory_manager, self.relation_store)

        self.event_bus.subscribe(FINDING_CREATED,    self._check_goal_success)
        self.event_bus.subscribe(FAILURE_ESCALATED,  self._handle_failure)
        self.event_bus.subscribe(OPERATOR_GUIDED,    self._handle_guide)
        self.event_bus.subscribe(OPERATOR_PIVOTED,   self._handle_pivot)
        self.event_bus.subscribe(OPERATOR_APPROVED,  self._handle_approval)
        self.event_bus.subscribe(OPERATOR_ABORTED,   self._handle_abort)
        self.event_bus.subscribe(GATE_REQUIRED,      self._on_gate_required)

    def start_engagement(self, engagement: Engagement) -> None:
        """Build objectives from runbook × target_type and set active objective."""
        self.target = engagement.target or engagement.name
        self.target_type = detect_target_type(self.target)
        self.objectives = self._build_objectives(engagement)
        if self.objectives:
            self._set_active_objective(0, engagement.id)

    def _build_objectives(self, engagement: Engagement) -> list[MissionObjective]:
        runbook_id = getattr(engagement, "runbook_id", None) or self._runbook.id
        target_type_val = getattr(self.target_type, "value", str(self.target_type)) if self.target_type else "domain"
        goal_text = getattr(self.goal, "description", "") or getattr(engagement, "goal_description", "")
        goal_id = self.goal.id if self.goal else ""

        # Try LLM-driven goal decomposition first
        if goal_text:
            workflow_objectives = self.workflow_engine.decompose_goal(
                goal=goal_text,
                target=self.target,
                target_type=target_type_val,
                runbook_id=runbook_id,
            )
            if workflow_objectives:
                logger.info(
                    "[WF] Goal decomposed into %d objectives via LLM", len(workflow_objectives)
                )
                return [
                    MissionObjective(
                        id=wobj.id,
                        template_id="llm_generated",
                        goal_id=goal_id,
                        engagement_id=engagement.id,
                        description=wobj.description,
                        capabilities=[],   # CyberAgent picks tools dynamically — no static cap list
                        success_criteria=[f"done_when:{wobj.done_when}"] if wobj.done_when else [],
                        gate=wobj.requires_gate,
                    )
                    for wobj in workflow_objectives
                ]
            logger.info("[WF] LLM decomposition unavailable, falling back to runbook templates")

        # Fallback: static OBJECTIVE_TEMPLATE_MAP
        try:
            templates: list[ObjectiveTemplate] = OBJECTIVE_TEMPLATE_MAP[runbook_id][target_type_val]
        except KeyError:
            logger.warning(
                "No objective templates for runbook=%s target_type=%s, using empty list",
                runbook_id, target_type_val,
            )
            return []

        return [
            MissionObjective(
                id=str(uuid4()),
                template_id=t.id,
                goal_id=goal_id,
                engagement_id=engagement.id,
                description=t.description,
                capabilities=t.capabilities,
                success_criteria=t.success_criteria,
                gate=t.gate,
            )
            for t in templates
        ]

    def get_active_objective(self) -> MissionObjective | None:
        if not self.objectives:
            return None
        if self._active_objective_idx >= len(self.objectives):
            return None
        return self.objectives[self._active_objective_idx]

    def _set_active_objective(self, idx: int, engagement_id: str) -> None:
        self._active_objective_idx = idx
        obj = self.get_active_objective()
        if obj:
            obj.status = "ACTIVE"
            self.event_bus.publish(Event(
                type=OBJECTIVE_STARTED,
                engagement_id=engagement_id,
                publisher="orchestrator",
                payload={"objective_id": obj.id, "description": obj.description},
            ))

    def advance_objective(self, engagement_id: str, status: str = "COMPLETE", reason: str = "") -> bool:
        """Move to next objective. Returns False if no more objectives.

        `status` is the terminal status recorded for the current objective
        ("COMPLETE" or "FAILED"); callers must pass FAILED when the objective
        produced no successful work.
        """
        obj = self.get_active_objective()
        if obj:
            obj.status = status
            self.event_bus.publish(Event(
                type=OBJECTIVE_COMPLETED,
                engagement_id=engagement_id,
                publisher="orchestrator",
                payload={"objective_id": obj.id, "status": status, "reason": reason},
            ))
        next_idx = self._active_objective_idx + 1
        if next_idx >= len(self.objectives):
            return False
        self._set_active_objective(next_idx, engagement_id)
        return True

    def _check_goal_success(self, event: Event) -> None:
        """After every finding, check if any success condition is met."""
        if not self.goal or self.goal.achieved:
            return
        finding_id = event.payload.get("finding_id")
        finding_data = event.payload.get("finding", {})
        # Informational recon (open ports, discovered paths) never satisfies a goal;
        # a goal needs a finding that actually demonstrates something.
        if str(finding_data.get("severity", "info")).lower() == "info":
            return
        for condition in self.goal.success_conditions:
            if self._condition_met(condition, finding_data):
                self.goal.achieved = True
                self.goal.achieved_condition = condition
                self.goal.evidence_finding_id = finding_id
                self.event_bus.publish(Event(
                    type=GOAL_ACHIEVED,
                    engagement_id=event.engagement_id,
                    publisher="orchestrator",
                    payload={
                        "condition": condition,
                        "finding_id": finding_id,
                    },
                ))
                logger.info("Goal achieved: %s", condition)
                return

    def _condition_met(self, condition: str, finding_data: dict) -> bool:
        """
        Use the DecisionEngine (Laya) for calibrated verification of the condition.
        Falls back to deterministic string match if Laya is unavailable.
        """
        try:
            # Laya-based verification (System 1 calibrated)
            prob = self.decision_engine.verify_condition(str(finding_data), condition) if self.decision_engine else None
            if prob is not None:
                if prob >= 0.7: # Confidence threshold
                    return True
                if prob < 0.3:
                    return False
        except Exception:
            pass

        # Fallback: Deterministic string match
        condition_lower = condition.lower()
        if ":" in condition_lower:
            key, val = condition_lower.split(":", 1)
            actual_val = str(finding_data.get(key, "")).lower()
            if val in actual_val:
                return True
        for val in finding_data.values():
            if isinstance(val, str) and condition_lower in val.lower():
                return True
        return False

    def _handle_failure(self, event: Event) -> None:
        objective_id = event.payload.get("objective_id")
        failure_reason = event.payload.get("failure_reason", "unknown")
        obj = next((o for o in self.objectives if o.id == objective_id), None)
        if obj is None:
            obj = self.get_active_objective()
        if obj is None:
            return

        if obj.attempt_count < 2:
            obj.attempt_count += 1
            new_level = tighten(self._runbook.opsec_level)
            if new_level is None:
                # Already SILENT — can't tighten; surface to operator
                self.event_bus.publish(Event(
                    type=GATE_REQUIRED,
                    engagement_id=event.engagement_id,
                    publisher="orchestrator",
                    payload={
                        "reason": "Objective failed at SILENT opsec — cannot retry. Skip or abort?",
                        "objective_id": obj.id,
                    },
                ))
            else:
                self._runbook.opsec_level = new_level
                obj.status = "PENDING"
                logger.info(
                    "Objective %s re-queued at opsec=%s (attempt %d)",
                    obj.id, new_level, obj.attempt_count,
                )
        else:
            obj.status = "FAILED"
            obj.failure_reason = failure_reason
            self.event_bus.publish(Event(
                type=OBJECTIVE_FAILED,
                engagement_id=event.engagement_id,
                publisher="orchestrator",
                payload={"objective_id": obj.id, "reason": failure_reason},
            ))

    def _handle_guide(self, event: Event) -> None:
        instruction = event.payload.get("instruction", "")
        if instruction:
            self._operator_notes.append(instruction)
            logger.info("Operator guide injected: %s", instruction)

    def _handle_pivot(self, event: Event) -> None:
        instruction = event.payload.get("instruction", "")
        logger.info("Operator pivot: %s", instruction)
        if instruction:
            self._operator_notes.append(f"[PIVOT] {instruction}")

    def _handle_approval(self, event: Event) -> None:
        obj = self.get_active_objective()
        if obj and obj.gate and obj.status == "PENDING":
            obj.status = "ACTIVE"
            logger.info("Gate approved for objective: %s", obj.id)

    def _handle_abort(self, event: Event) -> None:
        self._aborted = True
        logger.info("Engagement aborted by operator")

    def _on_gate_required(self, event: Event) -> None:
        pass  # surfaced to CLI

    def get_operator_notes(self) -> list[str]:
        notes = list(self._operator_notes)
        self._operator_notes.clear()
        return notes

    def approve_gate(self, engagement_id: str, phase: str, actor: str = "operator") -> None:
        _publish_decision(self, OPERATOR_APPROVED, engagement_id, phase, "approved", actor)

    def decline_gate(self, engagement_id: str, phase: str, actor: str = "operator") -> None:
        """Operator declined a gated phase. Only that phase's gated steps stay blocked;
        the run continues, including read-only investigation."""
        _publish_decision(self, OPERATOR_DECLINED, engagement_id, phase, "declined", actor)

    def answer_question(self, question_id: str, choice: str, value: str = "",
                        actor: str = "operator"):
        """Operator answer to a question raised mid-run (see core.operator_input).
        Raises ``InvalidAnswer`` when it does not fit the question."""
        return self.operator_input.answer(question_id, choice, value, actor)

    def abort(self, engagement_id: str) -> None:
        self.event_bus.publish(Event(
            type=OPERATOR_ABORTED,
            engagement_id=engagement_id,
            publisher="orchestrator",
            payload={},
        ))

    def shutdown(self) -> None:
        self.budget.close()
        self.memory_manager.close()
        EventBus.reset()


def _publish_decision(orch, event_type: str, engagement_id: str, phase: str, decision: str, actor: str) -> None:
    """Publish an operator gate decision and write it to the audit ledger, tied to
    the engagement, phase and the tasks that were waiting on the gate."""
    waiting = orch.gatekeeper.waiting_on(engagement_id, phase)
    payload = {"phase": phase, "decision": decision, "actor": actor,
               "task_ids": list(waiting), "capabilities": sorted(set(waiting.values()))}
    audit = getattr(orch, "_audit", None)
    if audit is not None:
        try:
            audit.emit(event_type, engagement_id=engagement_id, **payload)
        except Exception:  # audit outage must not lose the decision; ledger buffers and reports health
            pass
    orch.event_bus.publish(Event(type=event_type, engagement_id=engagement_id,
                                 publisher="orchestrator", payload=payload))
