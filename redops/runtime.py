"""Engagement runtime shared by the CLI and the TUI.

`run_engagement` does the setup and run that used to live only in the CLI
`start` command. The caller supplies the gate handler (how a gated phase is
answered), the question handler (how a mid-run question such as a silent proxy
capture is answered) and an optional event printer, so the CLI keeps its prompts
and the TUI routes gates and questions to the operator's screen.
"""
from __future__ import annotations

import asyncio
from dataclasses import asdict
from pathlib import Path
from typing import Callable
from uuid import uuid4

from redops.config import get_settings
from redops.core.event_bus import EventBus
from redops.core.events import (ALL_EVENT_TYPES, CAPTURE_SILENT, GATE_REQUIRED, OPERATOR_ABORTED,
                                WORKFLOW_PROPOSED, Event)
from redops.core.scope_gate import ScopeGate
from redops.core.target import detect_target_type
from redops.models import Engagement, EngagementRecord, FindingRecord, PhaseExecutionRecord, database, initialize_database
from redops.models.goal import Goal
from redops.orchestrator import RedOpsOrchestrator
from redops.runbooks.library import get_runbook

EventHandler = Callable[[Event], None]
GateHandler = Callable[[Event, RedOpsOrchestrator], None]
QuestionHandler = Callable[[Event, RedOpsOrchestrator], None]
# Asked when the model proposes a workflow. Optional: without one the proposal just waits for `redops workflow approve`.
ProposalHandler = Callable[[Event], None]

UNATTENDED_ACTOR = "unattended (no question handler)"


def _unattended_question(event: Event, orchestrator: RedOpsOrchestrator) -> None:
    """Used only when the caller gave no question handler: nobody can answer, so the
    question is answered skip, under an actor name that says so (audited, and the
    run's verdict lists the skipped task)."""
    qid = (event.payload or {}).get("question_id")
    if qid:
        orchestrator.answer_question(str(qid), "skip", actor=UNATTENDED_ACTOR)


def init_schema() -> None:
    from redops.persistence import ENGAGEMENT, init_stores, store_path
    settings = get_settings()
    init_stores(settings)  # migrate both stores before anything opens them
    initialize_database(store_path(settings, ENGAGEMENT))


def run_engagement(
    *,
    target: str,
    scope_definition,
    scope_path: Path,
    runbook: str = "full-pentest",
    goal: str = "",
    engagement_id: str | None = None,
    gate_handler: GateHandler,
    question_handler: QuestionHandler | None = None,
    proposal_handler: ProposalHandler | None = None,
    event_printer: EventHandler | None = None,
    write_report: bool = True,
    confirmation=None,
    state=None,
    workflow=None,
) -> dict:
    """Run one engagement to completion. Returns a summary dict (status, id, report path).

    The plan is computed here from the same inputs the run uses. If it contains active
    probes, ``confirmation`` (a ``preflight.Confirmation`` naming that plan's digest) is
    required, so the operator approves exactly what will run; otherwise
    ``ConfirmationRequired`` is raised before anything starts. ``state`` is an optional
    ``EngagementState`` that observes the run (and can cancel it).
    """
    from redops.preflight import build_preflight, require_confirmation
    from redops.core.agent_loop import AgentLoop
    from redops.core.cyber_agent import CyberAgent
    from redops.orchestrator.operator_log import OperatorLog

    init_schema()
    settings = get_settings()
    EventBus.reset()
    event_bus = EventBus.get_instance()
    scope_gate = ScopeGate(scope_definition, enforce_ports=settings.scope_enforce_ports, event_bus=event_bus)
    scope_gate.check(target)

    plan = build_preflight(target=target, scope_definition=scope_definition, runbook=get_runbook(runbook),
                           settings=settings, enforce_ports=settings.scope_enforce_ports, workflow=workflow)
    require_confirmation(plan, confirmation)

    engagement_id = engagement_id or f"eng-{uuid4().hex[:8]}"
    target_type = detect_target_type(target)
    operator_log = OperatorLog(settings.operator_log_path)
    operator_log.emit(
        "engagement_preflight", engagement_id=engagement_id, plan_digest=plan.digest,
        runbook=runbook, target=target, active=plan.requires_confirmation,
        confirmed=bool(confirmation), confirmed_by=confirmation.confirmed_by if confirmation else "",
        gates=plan.gates, plan=plan.to_dict(),
    )

    llm_on = bool(getattr(settings, "llm_enabled", True))
    operator_log.emit("llm_mode", engagement_id=engagement_id, llm_enabled=llm_on,
                      detail="model calls allowed" if llm_on else
                      "LLM off: no model is called; goal text ignored, runbook templates and default planner order used")

    goal_obj = Goal(
        description=goal or f"Pentest {target}",
        success_conditions=[goal] if goal else [],
    )
    orchestrator = RedOpsOrchestrator(
        settings,
        scope_gate=scope_gate,
        audit_logger=operator_log,
        runbook_id=runbook,
        goal=goal_obj,
        target=target,
    )
    orchestrator.budget.set_engagement(engagement_id)
    engagement = Engagement(
        name=target,
        scope=asdict(scope_definition),
        engagement_id=engagement_id,
        target=target,
        target_type=target_type.value,
        runbook_id=runbook,
        opsec_level=orchestrator._runbook.opsec_level,
        goal_description=goal_obj.description,
    )

    if event_printer is not None:
        for event_type in ALL_EVENT_TYPES:
            event_bus.subscribe(event_type, event_printer)
    event_bus.subscribe(GATE_REQUIRED, lambda e: gate_handler(e, orchestrator))
    ask = question_handler or _unattended_question
    event_bus.subscribe(CAPTURE_SILENT, lambda e: ask(e, orchestrator))
    if proposal_handler is not None:
        event_bus.subscribe(WORKFLOW_PROPOSED, proposal_handler)

    agent_loop = AgentLoop(
        planner=orchestrator.planner,
        execution_engine=orchestrator.execution_engine,
        memory_manager=orchestrator.memory_manager,
        event_bus=event_bus,
        config=settings,
        orchestrator=orchestrator,
    )
    cyber_agent = CyberAgent(
        llm_router=orchestrator.agent_router,
        planner=orchestrator.planner,
        execution_engine=orchestrator.execution_engine,
        memory_manager=orchestrator.memory_manager,
        event_bus=event_bus,
        settings=settings,
    )
    agent_loop.set_cyber_agent(cyber_agent)
    if workflow is not None:
        agent_loop.set_workflow(workflow, audit=operator_log.emit)
    if state is not None:
        state.engagement_id = engagement_id
        state.attach(event_bus)

        def _cancel(reason: str) -> None:
            event_bus.publish(Event(type=OPERATOR_ABORTED, engagement_id=engagement_id,
                                    publisher="operator", payload={"reason": reason}))
            orchestrator.execution_engine.cancel_all(reason)
        state.bind_cancel(_cancel)

    result = asyncio.run(agent_loop.run(engagement))
    summary = {"engagement_id": engagement_id, "status": result.status, "total_findings": result.total_findings,
               "duration_seconds": result.duration_seconds, "report": None,
               "failed_objectives": list(getattr(result, "failed_objectives", []) or []),
               "unrun_capabilities": list(getattr(result, "unrun_capabilities", []) or []),
               "llm_enabled": bool(getattr(settings, "llm_enabled", True))}

    wf_result = getattr(agent_loop, "workflow_result", None)
    if wf_result is not None:
        summary["workflow"] = wf_result.to_dict()

    # Surface runs that did not fully cover their target so a CLI user is never
    # told a scan "completed" when some of it failed, timed out or was cancelled.
    incomplete = orchestrator.execution_engine.incomplete_coverage(engagement_id)
    summary["incomplete_runs"] = [
        {"capability": c["capability"], "tool": c["tool"], "outcome": c["result"]["outcome"],
         "failed": c["result"]["failed"], "attempted": c["result"]["attempted"]}
        for c in incomplete
    ]

    # Audit state, so a degraded or tampered trail is never reported as a clean run.
    summary["audit"] = {
        "health": orchestrator.execution_engine.audit_health(),
        "verification": operator_log.verify().to_dict(),
    }

    summary["budget"] = orchestrator.budget.status(engagement_id)
    summary["provenance"] = orchestrator.execution_engine.provenance_summary(engagement_id)

    if write_report:
        try:
            from redops.reporting.package import export_engagement
            files = export_engagement(
                engagement_id, settings, summary=summary, engagement=engagement,
                findings=orchestrator.memory_manager.get_findings(engagement_id=engagement_id),
                tool_inventory={tid: p.installed for tid, p in orchestrator._tool_inventory.items()},
                coverage=orchestrator.execution_engine.coverage(engagement_id),
                audit=summary["audit"], state=state)
            summary["report"] = files["findings"]      # machine-readable, the key callers already read
            summary["report_md"] = files["report"]     # the human-readable handoff report
            summary["report_dir"] = files["dir"]
        except Exception as exc:  # report failure must not hide the run result
            summary["report_error"] = str(exc)

    orchestrator.shutdown()
    return summary
