from __future__ import annotations

import asyncio
import json
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import typer
import yaml

try:
    from redops.config import get_settings
    from redops.core.event_bus import EventBus
    from redops.core.events import ALL_EVENT_TYPES, GATE_REQUIRED, OPERATOR_GUIDED, OPERATOR_PIVOTED, Event
    from redops.core.scope_gate import ScopeDefinition, ScopeGate, ScopeViolation
    from redops.core.target import detect_target_type
    from redops.models import Engagement, EngagementRecord, FindingRecord, PhaseExecutionRecord, database, initialize_database
    from redops.models.goal import Goal
    from redops.orchestrator import RedOpsOrchestrator
    from redops.runbooks.library import RUNBOOKS
except ImportError:
    from config import get_settings
    from core.event_bus import EventBus
    from core.events import ALL_EVENT_TYPES, GATE_REQUIRED, OPERATOR_GUIDED, OPERATOR_PIVOTED, Event
    from core.scope_gate import ScopeDefinition, ScopeGate, ScopeViolation
    from core.target import detect_target_type
    from models import Engagement, EngagementRecord, FindingRecord, PhaseExecutionRecord, database, initialize_database
    from models.goal import Goal
    from orchestrator import RedOpsOrchestrator
    from runbooks.library import RUNBOOKS

app = typer.Typer(help="RedOps Agent CLI v0.3", rich_markup_mode=None, add_completion=False)


def log_line(level: str, message: str) -> None:
    typer.echo(f"[{datetime.now().strftime('%H:%M:%S')}] [{level}] {message}")


def init_schema() -> None:
    settings = get_settings()
    initialize_database(settings.database_path)
    database.create_tables([EngagementRecord, FindingRecord, PhaseExecutionRecord], safe=True)


def load_scope(path: Path) -> ScopeDefinition:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return ScopeDefinition(
        cidr_ranges=list(raw.get("cidr_ranges") or raw.get("cidr") or raw.get("ip_ranges") or []),
        domains=list(raw.get("domains") or raw.get("domain_allowlist") or raw.get("domain") or []),
        allowed_ports=[int(p) for p in (raw.get("allowed_ports") or raw.get("ports") or [])],
        denied_domains=list(raw.get("denied_domains") or raw.get("deny_domains") or []),
        denied_cidr_ranges=list(raw.get("denied_cidr_ranges") or raw.get("deny_cidr") or []),
    )


def _cli_event_handler(event: Event) -> None:
    from redops.core.events import FINDING_CREATED, OBJECTIVE_STARTED, OBJECTIVE_COMPLETED, OBJECTIVE_FAILED, GOAL_ACHIEVED
    if event.publisher == "cli":
        return
    if event.type == FINDING_CREATED:
        f = event.payload.get("finding", event.payload)
        log_line("FIND", f"phase={f.get('phase', '?')} | {f.get('title', '?')} | state={f.get('state', '?')}")
        return
    if event.type == OBJECTIVE_STARTED:
        log_line("OBJ ", f"Started: {event.payload.get('description', '?')}")
        return
    if event.type == OBJECTIVE_COMPLETED:
        log_line("OBJ ", f"Completed: {event.payload.get('objective_id', '?')}")
        return
    if event.type == OBJECTIVE_FAILED:
        log_line("WARN", f"Objective failed: {event.payload.get('reason', '?')}")
        return
    if event.type == GOAL_ACHIEVED:
        log_line("GOAL", f"ACHIEVED: {event.payload.get('condition', '?')}")
        return
    summary = " | ".join(f"{k}={v}" for k, v in list(event.payload.items())[:3])
    log_line(event.type[:8], summary)


def _gate_handler(event: Event, orchestrator: RedOpsOrchestrator) -> None:
    phase = event.payload.get("phase", event.payload.get("reason", "?"))
    log_line("GATE", f"{phase}")
    log_line("GATE", "Proceed? [y/n]:")
    try:
        answer = input().strip().lower()
        if answer == "y":
            orchestrator.approve_gate(event.engagement_id, str(phase))
        else:
            orchestrator.abort(event.engagement_id)
    except EOFError:
        log_line("GATE", "Non-interactive mode — auto-rejecting gate")
        orchestrator.abort(event.engagement_id)


@app.command()
def start(
    target: str = typer.Option(..., "--target", help="Target (domain, IP, CIDR, URL, or ASN)"),
    scope: Path = typer.Option(..., "--scope", exists=True, file_okay=True, dir_okay=False),
    runbook: str = typer.Option("full-pentest", "--runbook", help="Runbook ID"),
    goal: str = typer.Option("", "--goal", help="Goal description for the engagement"),
    engagement_id: str | None = typer.Option(None, "--engagement-id"),
) -> None:
    try:
        init_schema()
        settings = get_settings()
        scope_definition = load_scope(scope)
        EventBus.reset()
        event_bus = EventBus.get_instance()
        scope_gate = ScopeGate(scope_definition, enforce_ports=settings.scope_enforce_ports, event_bus=event_bus)
        scope_gate.check(target)

        engagement_id = engagement_id or f"eng-{uuid4().hex[:8]}"
        target_type = detect_target_type(target)

        from redops.orchestrator.operator_log import OperatorLog
        operator_log = OperatorLog(settings.operator_log_path)

        # Build goal object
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

        for event_type in ALL_EVENT_TYPES:
            event_bus.subscribe(event_type, _cli_event_handler)
        event_bus.subscribe(GATE_REQUIRED, lambda e: _gate_handler(e, orchestrator))

        from redops.core.agent_loop import AgentLoop
        from redops.core.cyber_agent import CyberAgent
        agent_loop = AgentLoop(
            planner=orchestrator.planner,
            execution_engine=orchestrator.execution_engine,
            memory_manager=orchestrator.memory_manager,
            event_bus=event_bus,
            config=settings,
            orchestrator=orchestrator,
        )
        cyber_agent = CyberAgent(
            llm_router=orchestrator.llm_router,
            planner=orchestrator.planner,
            execution_engine=orchestrator.execution_engine,
            memory_manager=orchestrator.memory_manager,
            event_bus=event_bus,
            settings=settings,
        )
        agent_loop.set_cyber_agent(cyber_agent)

        log_line("INFO", f"Engagement {engagement_id} | target={target} | type={target_type.value} | runbook={runbook}")
        log_line("INFO", f"Goal: {goal_obj.description}")
        result = asyncio.run(agent_loop.run(engagement))
        log_line("DONE", (
            f"status={result.status} | findings={result.total_findings} "
            f"| duration={result.duration_seconds:.1f}s"
        ))

        # Auto-generate JSON report next to the scope file
        try:
            from redops.reporting.report import ReportBuilder, JsonReporter
            all_findings = orchestrator.memory_manager.get_findings(engagement_id=engagement_id)
            tool_inv = {tid: p.installed for tid, p in orchestrator._tool_inventory.items()}
            report_obj = ReportBuilder().build(engagement, all_findings, tool_inv)
            report_path = scope.parent / f"report_{engagement_id}.json"
            JsonReporter().write(report_obj, report_path)
            log_line("INFO", f"Report: {report_path}")
        except Exception as rep_exc:
            log_line("WARN", f"Report generation failed: {rep_exc}")

        orchestrator.shutdown()
    except ScopeViolation as exc:
        log_line("ERROR", f"SCOPE VIOLATION: {exc}")
        raise typer.Exit(code=1) from exc
    except Exception as exc:
        log_line("ERROR", str(exc))
        raise typer.Exit(code=1) from exc


@app.command()
def runbooks_list() -> None:
    """List available runbooks."""
    for rb in RUNBOOKS.values():
        typer.echo(f"  {rb.id:<20} opsec={rb.opsec_level:<12} {rb.description}")


# Register as "runbooks" command
app.command(name="runbooks")(runbooks_list)


@app.command()
def guide(
    engagement_id: str = typer.Option(..., "--engagement-id"),
    instruction: str = typer.Argument(..., help="Instruction to inject into next planner call"),
) -> None:
    """Inject an operator guidance note into the active engagement."""
    event_bus = EventBus.get_instance()
    event_bus.publish(Event(
        type=OPERATOR_GUIDED,
        engagement_id=engagement_id,
        publisher="cli",
        payload={"instruction": instruction},
    ))
    log_line("INFO", f"Guide injected: {instruction}")


@app.command()
def pivot(
    engagement_id: str = typer.Option(..., "--engagement-id"),
    instruction: str = typer.Argument(..., help="Pivot instruction — changes active focus"),
) -> None:
    """Pivot the active engagement to a new focus."""
    event_bus = EventBus.get_instance()
    event_bus.publish(Event(
        type=OPERATOR_PIVOTED,
        engagement_id=engagement_id,
        publisher="cli",
        payload={"instruction": instruction},
    ))
    log_line("INFO", f"Pivot: {instruction}")


@app.command()
def status(engagement_id: str = typer.Option(..., "--engagement-id")) -> None:
    try:
        init_schema()
        engagement = EngagementRecord.get(EngagementRecord.engagement_id == engagement_id)
        records = PhaseExecutionRecord.select().where(PhaseExecutionRecord.engagement == engagement)
        phases: dict[str, tuple[str, int]] = {}
        for record in records:
            data = json.loads(record.data_json or "{}")
            phases[record.phase.upper()] = (str(data.get("status", record.to_state.lower())), len(data.get("findings", [])))
        for phase, (phase_status, count) in sorted(phases.items()):
            log_line("INFO", f"{phase}: {phase_status} | findings: {count}")
    except Exception as exc:
        log_line("ERROR", str(exc))
        raise typer.Exit(code=1) from exc


@app.command()
def findings(
    engagement_id: str = typer.Option(..., "--engagement-id"),
    phase: str | None = typer.Option(None, "--phase"),
    min_confidence: str | None = typer.Option(None, "--min-confidence"),
    min_state: str | None = typer.Option(None, "--min-state", help="observed|verified|reportable"),
) -> None:
    try:
        init_schema()
        engagement = EngagementRecord.get(EngagementRecord.engagement_id == engagement_id)
        query = FindingRecord.select().where(FindingRecord.engagement == engagement)
        if phase:
            query = query.where(FindingRecord.phase == phase)
        confidence_order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
        state_order = {"observed": 0, "verified": 1, "reportable": 2}
        min_conf_idx = confidence_order.get((min_confidence or "LOW").upper(), 0)
        min_state_idx = state_order.get((min_state or "observed").lower(), 0)
        output = []
        for record in query:
            evidence = json.loads(record.evidence_json or "{}")
            confidence = str(evidence.get("confidence", "LOW")).upper()
            state = str(evidence.get("state", "observed")).lower()
            if (confidence_order.get(confidence, 0) >= min_conf_idx
                    and state_order.get(state, 0) >= min_state_idx):
                output.append(evidence)
        typer.echo(json.dumps(output, indent=2, sort_keys=True))
    except Exception as exc:
        log_line("ERROR", str(exc))
        raise typer.Exit(code=1) from exc


@app.command()
def report(
    engagement_id: str = typer.Option(..., "--engagement-id"),
    output: Path = typer.Option(..., "--output", help="Output path (.json or .md)"),
) -> None:
    """Generate a report for a completed engagement."""
    try:
        init_schema()
        from redops.core.memory_manager import MemoryManager
        from redops.reporting.report import ReportBuilder, JsonReporter, MarkdownReporter
        from redops.config import get_settings as _gs

        settings = _gs()
        memory = MemoryManager(settings.memory.sqlite_path)
        findings = memory.get_findings(engagement_id=engagement_id)

        # Build a minimal engagement stub from DB
        try:
            eng_rec = EngagementRecord.get(EngagementRecord.engagement_id == engagement_id)
            eng_data = json.loads(eng_rec.scope_json or "{}")

            class _EngStub:
                pass
            stub = _EngStub()
            stub.engagement_id = engagement_id
            stub.target = eng_rec.name
            stub.target_type = eng_data.get("target_type", "domain")
            stub.runbook_id = eng_data.get("runbook_id", "")
            stub.goal_description = eng_data.get("goal_description", "")
            stub.started_at = eng_rec.created_at
            stub.completed_at = eng_rec.updated_at
        except Exception:
            stub = type("Eng", (), {
                "engagement_id": engagement_id, "target": "", "target_type": "domain",
                "runbook_id": "", "goal_description": "", "started_at": None, "completed_at": None,
            })()

        report_obj = ReportBuilder().build(stub, findings)

        if str(output).endswith(".md"):
            MarkdownReporter().write(report_obj, output)
        else:
            JsonReporter().write(report_obj, output)

        log_line("DONE", f"Report written: {output} | findings={len(findings)}")
    except Exception as exc:
        log_line("ERROR", str(exc))
        raise typer.Exit(code=1) from exc


@app.command()
def init_db() -> None:
    try:
        init_schema()
        log_line("DONE", "Database initialized")
    except Exception as exc:
        log_line("ERROR", str(exc))
        raise typer.Exit(code=1) from exc


if __name__ == "__main__":
    app()
