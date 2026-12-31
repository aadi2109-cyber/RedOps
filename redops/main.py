from __future__ import annotations

import sys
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
workflow_app = typer.Typer(help="Workflow files: chains of capabilities with conditions and loops",
                           rich_markup_mode=None, add_completion=False)
app.add_typer(workflow_app, name="workflow")
tools_app = typer.Typer(help="External tool binaries: install the pinned releases and check what is present",
                        rich_markup_mode=None, add_completion=False)
app.add_typer(tools_app, name="tools")
knowledge_app = typer.Typer(help="Knowledge packs: notes the model is given for one job",
                            rich_markup_mode=None, add_completion=False)
app.add_typer(knowledge_app, name="knowledge")


def log_line(level: str, message: str) -> None:
    typer.echo(f"[{datetime.now().strftime('%H:%M:%S')}] [{level}] {message}")


def init_schema() -> None:
    from redops.persistence import ENGAGEMENT, init_stores, store_path
    settings = get_settings()
    init_stores(settings)  # migrate both stores before anything opens them
    initialize_database(store_path(settings, ENGAGEMENT))


def load_scope(path: Path) -> ScopeDefinition:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return ScopeDefinition(
        cidr_ranges=list(raw.get("cidr_ranges") or raw.get("cidr") or raw.get("ip_ranges") or []),
        domains=list(raw.get("domains") or raw.get("domain_allowlist") or raw.get("domain") or []),
        allowed_ports=[int(p) for p in (raw.get("allowed_ports") or raw.get("ports") or [])],
        denied_domains=list(raw.get("denied_domains") or raw.get("deny_domains") or []),
        denied_cidr_ranges=list(raw.get("denied_cidr_ranges") or raw.get("deny_cidr") or []),
    )


# objective id -> description, so the CLI names an objective when it ends
_CLI_OBJECTIVES: dict[str, str] = {}


def _cli_event_handler(event: Event) -> None:
    from redops.core.events import (CAPTURE_SILENT, FINDING_CREATED, GOAL_ACHIEVED, OBJECTIVE_COMPLETED,
                                    OBJECTIVE_FAILED, OBJECTIVE_STARTED, OPERATOR_ANSWERED, TASK_COMPLETED,
                                    TASK_FAILED)
    if event.publisher == "cli":
        return
    if event.type in (TASK_COMPLETED, TASK_FAILED):
        from redops.operator_view import classify
        p = event.payload
        label, kind = classify(str(p.get("status", "")))
        extra = ""
        if kind == "partial" and p.get("attempted"):
            extra = f" ({p.get('failed')}/{p.get('attempted')} operations failed)"
        elif p.get("reason") and kind != "ok":
            extra = f" - {str(p['reason'])[:100]}"
        log_line("TASK" if kind in ("ok", "partial") else "WARN",
                 f"{p.get('capability', '?')}: {label}{extra}"
                 + (f" | findings={p.get('finding_count')}" if kind == "ok" else ""))
        return
    if event.type == FINDING_CREATED:
        f = event.payload.get("finding", event.payload)
        log_line("FIND", f"phase={f.get('phase', '?')} | {f.get('title', '?')} | state={f.get('state', '?')}")
        return
    if event.type == OBJECTIVE_STARTED:
        if event.payload.get("objective_id"):
            _CLI_OBJECTIVES[str(event.payload["objective_id"])] = str(event.payload.get("description") or "")
        log_line("OBJ ", f"Started: {event.payload.get('description', '?')}")
        return
    if event.type in (OBJECTIVE_COMPLETED, OBJECTIVE_FAILED):
        # advance_objective reports a failed or skipped objective as OBJECTIVE_COMPLETED with a
        # status; it is not shown as "Completed".
        p = event.payload
        oid = str(p.get("objective_id") or "")
        name = _CLI_OBJECTIVES.get(oid) or oid or "?"
        status = "FAILED" if event.type == OBJECTIVE_FAILED else str(p.get("status") or "COMPLETE").upper()
        if status == "FAILED":
            log_line("WARN", f"Objective failed: {name}" + (f": {p['reason']}" if p.get("reason") else ""))
        elif status == "SKIPPED":
            log_line("OBJ ", f"Skipped: {name}" + (f" ({p['reason']})" if p.get("reason") else ""))
        else:
            log_line("OBJ ", f"Completed: {name}")
        return
    if event.type == GOAL_ACHIEVED:
        log_line("GOAL", f"ACHIEVED: {event.payload.get('condition', '?')}")
        return
    if event.type == CAPTURE_SILENT:
        return  # the question handler prints it with the choices
    if event.type == OPERATOR_ANSWERED:
        p = event.payload
        log_line("ASK ", f"answered {p.get('choice', '?')} by {p.get('actor', 'operator')}"
                         + (f" ({p['value']})" if p.get("value") else ""))
        return
    summary = " | ".join(f"{k}={v}" for k, v in list(event.payload.items())[:3])
    log_line(event.type[:8], summary)


# (engagement_id, phase) pairs the operator declined. Each blocked exploit step
# re-raises the gate, so a decline is remembered instead of asking again.
_DECLINED_GATES: set[tuple[str, str]] = set()


def _decline(orchestrator: RedOpsOrchestrator, engagement_id: str, phase: str) -> None:
    _DECLINED_GATES.add((engagement_id, phase))
    orchestrator.decline_gate(engagement_id, phase)


def _gate_handler(event: Event, orchestrator: RedOpsOrchestrator) -> None:
    phase = str(event.payload.get("phase", event.payload.get("reason", "?")))
    key = (event.engagement_id, phase)
    if key in _DECLINED_GATES:
        return
    log_line("GATE", f"{phase}")
    log_line("GATE", "Proceed? [y/n]:")
    try:
        answer = input().strip().lower()
    except EOFError:
        log_line("GATE", "Non-interactive mode — gate declined; read-only steps continue")
        answer = "n"
    if answer == "y":
        orchestrator.approve_gate(event.engagement_id, phase)
    else:
        _decline(orchestrator, event.engagement_id, phase)


_QUESTION_KEYS = {"w": "wait", "i": "import_har", "s": "skip", "a": "abort"}
NON_INTERACTIVE_ACTOR = "non-interactive (no terminal)"


def _proposal_handler(event: Event) -> None:
    """The model proposed a workflow: show it and let the operator install it now (y), reject it (n) or leave
    it for later (anything else). Without a terminal, or with ``--yes``, nothing is ever approved here: a
    proposal waits for ``redops workflow approve``. The decision is for the file as shown (its hash)."""
    import sys
    from redops.workflows import registry as wf_registry
    from redops.workflows.describe import describe
    from redops.workflows.loader import WorkflowError

    p = event.payload or {}
    pid = str(p.get("proposal_id", ""))
    try:
        prop = wf_registry.get_proposal(pid)
    except WorkflowError as exc:
        log_line("WARN", f"proposal {pid!r}: {exc}")
        return
    if prop.workflow is None:
        log_line("WARN", f"proposal {pid!r} does not validate: {prop.error}")
        return
    log_line("ASK ", f"The model proposed workflow {pid!r} (it cannot run until you approve it):")
    typer.echo(describe(prop.workflow))
    later = f"left pending: `redops workflow show {pid}` then `redops workflow approve {pid}`"
    if not sys.stdin.isatty():
        log_line("ASK ", f"Non-interactive: {later}")
        return
    log_line("ASK ", f"Install {pid!r} so the model can call it? [y] approve  [n] reject  [Enter] decide later:")
    try:
        raw = input().strip().lower()
    except EOFError:
        log_line("ASK ", later)
        return
    try:
        if raw in ("y", "yes"):
            wf_registry.approve(pid, actor="operator(cli, during run)", audit=_workflow_audit(),
                                expect_sha256=prop.workflow.sha256)
            log_line("OK  ", f"workflow {pid!r} installed; the model may call it from its next action")
        elif raw in ("n", "no"):
            wf_registry.reject(pid, actor="operator(cli, during run)", audit=_workflow_audit())
            log_line("OK  ", f"workflow proposal {pid!r} rejected")
        else:
            log_line("ASK ", later)
    except WorkflowError as exc:
        log_line("FAIL", str(exc))


def _question_handler(event: Event, orchestrator: RedOpsOrchestrator) -> None:
    """A silent proxy capture (or none configured): ask the operator what to do.
    Nothing is skipped without an answer; without a terminal the answer is ``skip``,
    recorded under an actor name that says so."""
    from redops.core.operator_input import OPTION_LABELS, InvalidAnswer
    p = event.payload or {}
    qid = str(p.get("question_id", ""))
    options = [o for o in p.get("options", []) if o in _QUESTION_KEYS.values()]
    log_line("ASK ", f"Capture silent ({p.get('reason', '?')}) for {p.get('capability', '?')} "
                     f"on {p.get('target', '?')}: {p.get('detail', '')}")
    for key, choice in _QUESTION_KEYS.items():
        if choice in options:
            log_line("ASK ", f"  [{key}] {OPTION_LABELS.get(choice, choice)}")
    for _ in range(5):
        log_line("ASK ", "Choice [" + "/".join(k for k, c in _QUESTION_KEYS.items() if c in options) + "]:")
        try:
            raw = input().strip().lower()
        except EOFError:
            log_line("ASK ", "Non-interactive mode: traffic analysis skipped (recorded as skipped, not complete)")
            orchestrator.answer_question(qid, "skip", actor=NON_INTERACTIVE_ACTOR)
            return
        choice = _QUESTION_KEYS.get(raw[:1], raw)
        value = ""
        if choice == "import_har":
            log_line("ASK ", "HAR file (path inside the capture directory):")
            try:
                value = input().strip()
            except EOFError:
                value = ""
        try:
            orchestrator.answer_question(qid, choice, value, actor="operator(cli)")
            return
        except InvalidAnswer as exc:
            log_line("WARN", str(exc))
    log_line("WARN", "No valid answer after 5 tries: traffic analysis skipped")
    orchestrator.answer_question(qid, "skip", actor="operator(cli, no valid answer)")


def _stdin_is_tty() -> bool:
    return sys.stdin.isatty()


def _apply_no_llm(no_llm: bool) -> None:
    """`--no-llm` is REDOPS_LLM_ENABLED=false for this process, so the preview, the run and every reader agree."""
    if no_llm:
        import os
        from redops.config import get_settings as _gs
        os.environ["REDOPS_LLM_ENABLED"] = "false"
        _gs.cache_clear()
        log_line("INFO", "LLM OFF (--no-llm): no model is called; any --goal text is ignored and the "
                         "runbook templates and default planner order are used")


def _apply_context_budget(tokens: int | None) -> None:
    """`--context-budget N` is REDOPS_CONTEXT_BUDGET_TOKENS=N for this process: how many tokens of
    findings the model may be shown each step (the model's window still limits it)."""
    if tokens is None:
        return
    if tokens <= 0:
        typer.echo("--context-budget must be a positive number of tokens", err=True)
        raise typer.Exit(code=2)
    import os
    from redops.config import get_settings as _gs
    os.environ["REDOPS_CONTEXT_BUDGET_TOKENS"] = str(tokens)
    _gs.cache_clear()


def _apply_knowledge(names: list[str] | None) -> None:
    """`--knowledge NAME` (repeatable) is REDOPS_KNOWLEDGE_PACKS=a,b for this process. Unknown or unusable packs end
    the command: the model must not run without notes the operator asked for."""
    if not names:
        return
    import os
    from redops.config import get_settings as _gs
    from redops.knowledge.packs import KnowledgeError, discover, parse_names, selected
    os.environ["REDOPS_KNOWLEDGE_PACKS"] = ",".join(parse_names(",".join(names)))
    _gs.cache_clear()
    try:
        selected(_gs(), discover())
    except KnowledgeError as exc:
        log_line("FAIL", str(exc))
        raise typer.Exit(code=2) from exc


def _load_workflow(path: Path | None, options: list[str] | None = None):
    """The workflow file given with --workflow, validated and bound to the --workflow-option values, or None.
    A bad file or option ends the command (exit 2)."""
    if path is None:
        if options:
            log_line("FAIL", "--workflow-option needs --workflow")
            raise typer.Exit(code=2)
        return None
    from redops.workflows.loader import WorkflowError, load_file
    from redops.workflows.options import OptionError, bind, parse_assignments
    try:
        return bind(load_file(path), parse_assignments(options), from_text=True)
    except (WorkflowError, OptionError) as exc:
        log_line("FAIL", str(exc))
        raise typer.Exit(code=2) from exc


def _build_plan(target: str, scope: Path, runbook: str, workflow=None):
    from redops.preflight import build_preflight
    from redops.runbooks.library import get_runbook

    settings = get_settings()
    try:
        rb = get_runbook(runbook)
    except KeyError as exc:
        log_line("ERROR", str(exc))
        raise typer.Exit(code=1) from exc
    return build_preflight(target=target, scope_definition=load_scope(scope), runbook=rb,
                           settings=settings, enforce_ports=settings.scope_enforce_ports, workflow=workflow)


@app.command()
def plan(
    target: str = typer.Option(..., "--target", help="Target (domain, IP, CIDR, URL, or ASN)"),
    scope: Path = typer.Option(..., "--scope", exists=True, file_okay=True, dir_okay=False),
    runbook: str = typer.Option("full-pentest", "--runbook", help="Runbook ID"),
    as_json: bool = typer.Option(False, "--json", help="Print the plan as JSON"),
    no_llm: bool = typer.Option(False, "--no-llm", help="Plan for a run that calls no model"),
    context_budget: int | None = typer.Option(None, "--context-budget", help="Tokens of findings the model may be shown each step (default: automatic from the model's window)"),
    workflow: Path | None = typer.Option(None, "--workflow", exists=True, dir_okay=False, help="Run this workflow file at the start of the engagement (see `redops workflow validate`)"),
    workflow_option: list[str] = typer.Option(None, "--workflow-option", help="Set an option the workflow declares: NAME=VALUE (repeatable; lists are comma-separated)"),
    knowledge: list[str] = typer.Option(None, "--knowledge", help="Give the model the notes of this knowledge pack (repeatable; see `redops knowledge list`)"),
) -> None:
    """Show what an engagement would do, without sending anything. Exit 1 if the target is out of scope."""
    _apply_no_llm(no_llm)
    _apply_context_budget(context_budget)
    _apply_knowledge(knowledge)
    p = _build_plan(target, scope, runbook, _load_workflow(workflow, workflow_option))
    typer.echo(json.dumps(p.to_dict(), indent=2) if as_json else p.render())
    if not p.target_in_scope:
        raise typer.Exit(code=1)


@app.command()
def start(
    target: str = typer.Option(..., "--target", help="Target (domain, IP, CIDR, URL, or ASN)"),
    scope: Path = typer.Option(..., "--scope", exists=True, file_okay=True, dir_okay=False),
    runbook: str = typer.Option("full-pentest", "--runbook", help="Runbook ID"),
    goal: str = typer.Option("", "--goal", help="Goal description for the engagement"),
    engagement_id: str | None = typer.Option(None, "--engagement-id"),
    yes: bool = typer.Option(False, "--yes", help="Confirm active probes without prompting (for automation)"),
    no_llm: bool = typer.Option(False, "--no-llm", help="Call no model: runbook templates and the default planner order"),
    context_budget: int | None = typer.Option(None, "--context-budget", help="Tokens of findings the model may be shown each step (default: automatic from the model's window)"),
    workflow: Path | None = typer.Option(None, "--workflow", exists=True, dir_okay=False, help="Run this workflow file at the start of the engagement (see `redops workflow validate`)"),
    workflow_option: list[str] = typer.Option(None, "--workflow-option", help="Set an option the workflow declares: NAME=VALUE (repeatable; lists are comma-separated)"),
    knowledge: list[str] = typer.Option(None, "--knowledge", help="Give the model the notes of this knowledge pack (repeatable; see `redops knowledge list`)"),
) -> None:
    import sys

    _apply_no_llm(no_llm)
    _apply_context_budget(context_budget)
    _apply_knowledge(knowledge)

    from redops.operator_view import EngagementState, verdict
    from redops.preflight import Confirmation, ConfirmationRequired
    from redops.runtime import run_engagement
    try:
        scope_definition = load_scope(scope)
        wf = _load_workflow(workflow, workflow_option)
        preview = _build_plan(target, scope, runbook, wf)
        typer.echo(preview.render())
        if not preview.target_in_scope:
            raise ScopeViolation(preview.target_rejection)
        confirmation = None
        if preview.requires_confirmation:
            if yes:
                confirmation = Confirmation(preview.digest, "operator(--yes)")
            elif _stdin_is_tty():
                if not typer.confirm("Start this engagement and send the active probes above?", default=False):
                    log_line("INFO", "Not confirmed; nothing was run")
                    raise typer.Exit(code=1)
                confirmation = Confirmation(preview.digest, "operator(cli)")
            else:
                log_line("ERROR", "Active probes need explicit confirmation and no terminal is attached; "
                                  "review `redops plan` and re-run with --yes")
                raise typer.Exit(code=1)
        state = EngagementState()
        summary = run_engagement(
            target=target,
            scope_definition=scope_definition,
            scope_path=scope,
            runbook=runbook,
            goal=goal,
            engagement_id=engagement_id,
            gate_handler=_gate_handler,
            question_handler=_question_handler,
            proposal_handler=None if yes else _proposal_handler,
            event_printer=_cli_event_handler,
            confirmation=confirmation,
            state=state,
            workflow=wf,
        )
        outcome, reasons = verdict(summary, state)
        wf_summary = summary.get("workflow")
        if wf_summary:
            log_line("INFO" if wf_summary["status"] == "complete" else "WARN",
                     f"workflow {wf_summary['workflow']}: {wf_summary['status']}, {wf_summary['runs']} capability runs"
                     + (f" (stopped: {wf_summary['stop_reason']})" if wf_summary["stop_reason"] else ""))
        log_line("DONE", f"status={summary['status']} ({outcome}) | findings={summary['total_findings']} "
                         f"| duration={summary['duration_seconds']:.1f}s")
        if reasons:
            log_line("WARN", "NOT FULLY COMPLETE: " + "; ".join(reasons))
        for run in summary.get("incomplete_runs", []):
            log_line("WARN", f"Incomplete coverage: {run['capability']} via {run['tool']} "
                             f"= {run['outcome']} ({run['failed']}/{run['attempted']} operations failed)")
        audit = summary.get("audit", {})
        if audit.get("health", {}).get("state") == "degraded":
            h = audit["health"]
            log_line("WARN", f"AUDIT DEGRADED: {h['failed_writes']} failed ledger writes, "
                             f"{h['buffered']} records unwritten, last error: {h['last_error']}")
        if audit.get("verification") and not audit["verification"]["ok"]:
            log_line("WARN", f"AUDIT LEDGER FAILED VERIFICATION: "
                             f"{len(audit['verification']['errors'])} problem(s); run `verify-ledger`")
        prov = summary.get("provenance") or {}
        if prov.get("integrity_failures"):
            log_line("WARN", f"EVIDENCE INTEGRITY FAILED for {len(prov['integrity_failures'])} record(s)")
        if prov.get("persist_failures"):
            log_line("WARN", f"{prov['persist_failures']} evidence/replay write(s) failed; "
                             "provenance for this run is incomplete")
        b = summary.get("budget") or {}
        if b.get("halted"):
            log_line("WARN", f"LLM BUDGET HALTED: ${b['spent_usd']:.4f} of ${b['halt_at_usd']:.2f} spent "
                             f"({b['refused_calls']} calls refused); {b['halt_reason']}")
        elif b.get("warned"):
            log_line("WARN", f"LLM budget warning: ${b['spent_usd']:.4f} spent, "
                             f"${b['remaining_usd']:.4f} left before the ${b['halt_at_usd']:.2f} hard limit")
        if summary.get("report"):
            log_line("INFO", f"Report: {summary['report']}")
        elif summary.get("report_error"):
            log_line("WARN", f"Report generation failed: {summary['report_error']}")
    except ScopeViolation as exc:
        log_line("ERROR", f"SCOPE VIOLATION: {exc}")
        raise typer.Exit(code=1) from exc
    except ConfirmationRequired as exc:
        log_line("ERROR", str(exc))
        raise typer.Exit(code=1) from exc
    except typer.Exit:
        raise
    except Exception as exc:
        log_line("ERROR", str(exc))
        raise typer.Exit(code=1) from exc


@app.command()
def db_status() -> None:
    """Show each data store's path, schema version and integrity. Exit code 1 on a problem."""
    from redops import persistence

    settings = get_settings()
    bad = False
    for name, info in persistence.status(settings).items():
        if not info["exists"]:
            log_line("INFO", f"{name}: {info['path']} (not created yet; latest schema v{info['latest_version']})")
            continue
        state = "ok" if not info["integrity"] and info["schema_version"] == info["latest_version"] else "ATTENTION"
        log_line("INFO" if state == "ok" else "WARN",
                 f"{name}: {info['path']} schema v{info['schema_version']}/v{info['latest_version']} {state}")
        for problem in info["integrity"]:
            log_line("FAIL", f"{name}: {problem}")
        bad = bad or bool(info["integrity"]) or info["schema_version"] > info["latest_version"]
    if bad:
        raise typer.Exit(code=1)


@app.command()
def db_backup(dest: Path = typer.Argument(..., help="Directory to write the backup into")) -> None:
    """Back up every data store (consistent copy, integrity-checked, with a manifest)."""
    from redops import persistence

    try:
        manifest = persistence.backup_all(get_settings(), dest)
    except persistence.PersistenceError as exc:
        log_line("FAIL", str(exc))
        raise typer.Exit(code=1) from exc
    for name, info in manifest["stores"].items():
        log_line("OK" if "file" in info else "INFO", f"{name}: {info.get('file') or info.get('skipped')}")


@app.command()
def db_restore(
    store: str = typer.Argument(..., help="engagement or kernel"),
    backup: Path = typer.Argument(..., exists=True, dir_okay=False, help="Backup file from db-backup"),
    replace: bool = typer.Option(False, "--replace", help="Replace an existing database (it is kept aside)"),
) -> None:
    """Restore one store from a backup. Stop RedOps first."""
    from redops import persistence

    try:
        info = persistence.restore_store(get_settings(), store, backup, replace=replace)
    except persistence.PersistenceError as exc:
        log_line("FAIL", str(exc))
        raise typer.Exit(code=1) from exc
    log_line("OK", f"restored {store} to {info['restored_to']} (schema v{info['schema_version']})")
    if info["kept_previous"]:
        log_line("INFO", f"previous database kept at {info['kept_previous']}")


@workflow_app.command("validate")
def workflow_validate(
    path: Path = typer.Argument(..., exists=True, dir_okay=False, help="Workflow YAML file"),
    no_tool_check: bool = typer.Option(False, "--no-tool-check", help="Do not check pinned tool ids against the registry"),
) -> None:
    """Check a workflow file and show what it can run. Runs nothing. Exit code 1 if the file is invalid."""
    from redops.workflows.describe import describe
    from redops.workflows.loader import WorkflowError, load_file

    try:
        wf = load_file(path, check_tools=not no_tool_check)
    except WorkflowError as exc:
        log_line("FAIL", str(exc))
        raise typer.Exit(code=1) from exc
    typer.echo(describe(wf))
    log_line("OK", f"{wf.id}: valid, at most {wf.max_runs} capability runs")


def _workflow_audit():
    """The audit hook the workflow commands write through (the operator ledger)."""
    from redops.kernel.ledger import Ledger
    return Ledger(get_settings().operator_log_path).emit


@workflow_app.command("list")
def workflow_list() -> None:
    """List installed workflows (the ones the model may call) and any file that failed to load."""
    from redops.workflows import registry as wf_registry

    reg = wf_registry.load_registry()
    log_line("INFO", f"workflows directory: {wf_registry.workflows_dir()}")
    for wf in reg.workflows.values():
        typer.echo(f"  {wf.id:<24} {wf.max_runs:>4} runs at most  {wf.name}")
    if not reg.workflows:
        typer.echo("  (none installed)")
    for name, message in reg.errors:
        log_line("FAIL", message)
    pending = len(wf_registry.list_proposals())
    if pending:
        log_line("INFO", f"{pending} proposal(s) waiting: redops workflow proposals")


@workflow_app.command("proposals")
def workflow_proposals() -> None:
    """List workflows the model proposed. Nothing in this list can run until you approve it."""
    from redops.workflows import registry as wf_registry

    props = wf_registry.list_proposals()
    for p in props:
        runs = f"{p.workflow.max_runs} runs at most" if p.workflow else f"INVALID: {p.error}"
        typer.echo(f"  {p.id:<24} {runs}  proposed {p.proposed_at[:19]} by {p.proposed_by or '?'} "
                   f"(engagement {p.engagement_id or '-'})")
    if not props:
        typer.echo("  (no proposals waiting)")


@workflow_app.command("show")
def workflow_show(workflow_id: str = typer.Argument(..., help="Proposal id")) -> None:
    """Show a proposed workflow: what it can run, then the file as proposed."""
    from redops.workflows import registry as wf_registry
    from redops.workflows.describe import describe
    from redops.workflows.loader import WorkflowError

    try:
        prop = wf_registry.get_proposal(workflow_id)
    except WorkflowError as exc:
        log_line("FAIL", str(exc))
        raise typer.Exit(code=1) from exc
    if prop.workflow is None:
        log_line("FAIL", f"this proposal no longer validates: {prop.error}")
    else:
        typer.echo(describe(prop.workflow))
    typer.echo("\n--- file as proposed ---\n" + prop.path.read_text(encoding="utf-8"))


@workflow_app.command("approve")
def workflow_approve(
    workflow_id: str = typer.Argument(..., help="Proposal id"),
    yes: bool = typer.Option(False, "--yes", help="Approve without asking (for automation)"),
) -> None:
    """Install a proposed workflow so the model can call it. You see what it can run first."""
    from redops.workflows import registry as wf_registry
    from redops.workflows.describe import describe
    from redops.workflows.loader import WorkflowError

    try:
        prop = wf_registry.get_proposal(workflow_id)
        if prop.workflow is None:
            raise WorkflowError(f"the proposal no longer validates: {prop.error}")
        typer.echo(describe(prop.workflow))
        if not yes:
            if not _stdin_is_tty():
                log_line("ERROR", "no terminal is attached; review it with `redops workflow show` and re-run with --yes")
                raise typer.Exit(code=1)
            if not typer.confirm("Install this workflow so the model can call it?", default=False):
                log_line("INFO", "Not approved; nothing was installed")
                raise typer.Exit(code=1)
        wf_registry.approve(workflow_id, actor="operator(cli)", audit=_workflow_audit())
    except WorkflowError as exc:
        log_line("FAIL", str(exc))
        raise typer.Exit(code=1) from exc
    log_line("OK", f"installed {workflow_id} in {wf_registry.workflows_dir()}")


@workflow_app.command("reject")
def workflow_reject(workflow_id: str = typer.Argument(..., help="Proposal id")) -> None:
    """Delete a proposed workflow."""
    from redops.workflows import registry as wf_registry
    from redops.workflows.loader import WorkflowError

    try:
        wf_registry.reject(workflow_id, actor="operator(cli)", audit=_workflow_audit())
    except WorkflowError as exc:
        log_line("FAIL", str(exc))
        raise typer.Exit(code=1) from exc
    log_line("OK", f"rejected {workflow_id}")


@knowledge_app.command("list")
def knowledge_list() -> None:
    """List the packs you can choose with --knowledge, and any folder that could not be loaded."""
    from redops.knowledge import packs as kp

    catalog = kp.discover()
    log_line("INFO", f"operator packs directory: {kp.knowledge_dir()}")
    for pack in catalog.packs.values():
        info = pack.summary()
        typer.echo(f"  {pack.name:<28} {pack.source:<9} {info['files']:>3} notes  ~{info['tokens']:,} tokens")
    if not catalog.packs:
        typer.echo("  (no packs)")
    for line in catalog.errors:
        log_line("FAIL", line)


@knowledge_app.command("show")
def knowledge_show(name: str = typer.Argument(..., help="Pack name")) -> None:
    """Print a pack exactly as the model would be given it (after cleaning)."""
    from redops.knowledge import packs as kp

    pack = kp.discover().packs.get(name)
    if pack is None:
        log_line("FAIL", f"no usable pack named {name!r}; see `redops knowledge list`")
        raise typer.Exit(code=1)
    typer.echo(kp.render([pack], 10 ** 9).text)


@knowledge_app.command("import")
def knowledge_import(
    name: str = typer.Argument(..., help="Name for the new pack"),
    files: list[Path] = typer.Argument(..., help="Markdown files to copy into it", exists=True),
    replace: bool = typer.Option(False, "--replace", help="Overwrite an existing pack of that name"),
) -> None:
    """Copy notes into a pack in your own directory: cleaned, split at ## headings to fit, and checked against the
    pack limits before anything is kept. Nothing is copied into the repository."""
    from redops.knowledge import packs as kp

    try:
        pack = kp.import_notes(name, list(files), replace=replace)
    except kp.KnowledgeError as exc:
        log_line("FAIL", str(exc))
        raise typer.Exit(code=1) from exc
    info = pack.summary()
    log_line("OK", f"{name}: {info['files']} notes, about {info['tokens']:,} tokens, in {pack.path}")
    log_line("INFO", f"use it with: redops plan ... --knowledge {name}")


@tools_app.command("check")
def tools_check() -> None:
    """Show each external tool: installed (and where), missing, and whether the lock pins a release for it.
    Exit code 1 when something the lock covers is missing."""
    from redops.toolchain import installer, lock

    try:
        pins = lock.load()
    except lock.LockError as exc:
        log_line("FAIL", str(exc))
        raise typer.Exit(code=1) from exc
    installer.ensure_tool_path()
    plat = lock.current_platform()
    log_line("INFO", f"bin directory: {installer.bin_dir()}   platform: {plat}")
    missing = 0
    for pin in pins.values():
        found = installer.which(pin.binary)
        if found:
            state = f"installed   {found}"
        elif not pin.pinned:
            state = "missing     (no release pinned yet in the lock)"
        elif pin.asset_for(plat) is None:
            state = f"missing     (no release pinned for {plat}; install it with your package manager)"
        else:
            state = f"missing     (redops tools install {pin.name} will install {pin.version})"
        if not found:
            missing += 1
        pinned = f"pinned {pin.version}" if pin.pinned else "not pinned"
        typer.echo(f"  {pin.name:<12} {state:<62} [{pinned}]")
    typer.echo("  Also used, installed from your OS packages: nmap, sqlmap (and rustscan, amass, nikto if you use them).")
    if missing:
        log_line("WARN", f"{missing} tool(s) missing; a missing tool is only listed as not run, it never stops an engagement")
        raise typer.Exit(code=1)


@tools_app.command("install")
def tools_install(
    names: list[str] = typer.Argument(None, help="Tools to install (default: every tool the lock pins)"),
) -> None:
    """Download the pinned release of each tool, check its SHA-256 against the lock, and install it into the bin
    directory (~/.redops/bin, REDOPS_BIN_DIR overrides). Nothing is installed if a checksum does not match."""
    from redops.toolchain import installer, lock

    try:
        pins = lock.load()
    except lock.LockError as exc:
        log_line("FAIL", str(exc))
        raise typer.Exit(code=1) from exc
    wanted = list(names or pins)
    unknown = [n for n in wanted if n not in pins]
    if unknown:
        log_line("FAIL", f"not in the lock: {', '.join(unknown)}. Known: {', '.join(pins)}")
        raise typer.Exit(code=2)
    failed = 0
    for name in wanted:
        result = installer.install(pins[name])
        level = {"installed": "OK", "skipped": "SKIP", "failed": "FAIL"}[result.status]
        log_line(level, f"{name}: {result.detail}" + (f" -> {result.path}" if result.path else ""))
        failed += result.status == "failed"
    if any(not pins[n].pinned for n in wanted) and not names:
        log_line("INFO", "entries that are not pinned yet are skipped on purpose: nothing is downloaded without a checksum")
    log_line("INFO", f"add {installer.bin_dir()} to your PATH to use the tools outside RedOps (RedOps itself finds them there)")
    if failed:
        raise typer.Exit(code=1)


@app.command()
def verify_ledger(
    path: Path = typer.Argument(None, help="Ledger file (default: the configured operator log)"),
) -> None:
    """Check an audit ledger's sequence numbers and hash chain. Exit code 1 if it fails."""
    from redops.kernel.ledger import verify_ledger as _verify

    target = path or Path(get_settings().operator_log_path)
    report = _verify(target)
    log_line("INFO", f"{target}: {report.records} chained records, {report.legacy_lines} legacy lines")
    for e in report.errors:
        log_line("FAIL", f"line {e['line']}: {e['kind']}: {e['message']}")
    if not report.ok:
        raise typer.Exit(code=1)
    log_line("OK", "ledger verified" + ("" if report.head_checked else " (no head file: tail truncation not checkable)"))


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
    """How the run went and what each tool did, read from the findings store, the ledger and summary.json."""
    try:
        from redops.config import get_settings as _gs
        from redops.reporting.package import build_report

        built, summary = build_report(engagement_id, _gs())
        if not built.findings and not summary and not built.coverage:
            raise ValueError(f"no run found for engagement {engagement_id}")
        run = built.run or {}
        if run:
            log_line("INFO", f"run: {run.get('status', '')} | verdict: {run.get('verdict', '')}")
            for reason in run.get("reasons") or []:
                log_line("INFO", f"  {reason}")
        counts: dict[str, int] = {}
        for f in built.findings:
            counts[f.phase.upper() or "UNKNOWN"] = counts.get(f.phase.upper() or "UNKNOWN", 0) + 1
        for c in built.coverage:
            r = c.get("result", {})
            log_line("INFO", f"{c.get('capability')} via {c.get('tool')}: {r.get('outcome')}")
        for phase, count in sorted(counts.items()):
            log_line("INFO", f"{phase}: findings: {count}")
        log_line("INFO", f"total findings: {len(built.findings)}")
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
    """Print the engagement's findings as JSON, from the same store the report reads."""
    try:
        from redops.config import get_settings as _gs
        from redops.reporting.package import build_report

        built, summary = build_report(engagement_id, _gs())
        if not built.findings and not summary and not built.coverage:
            raise ValueError(f"no run found for engagement {engagement_id}")
        confidence_order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
        state_order = {"observed": 0, "verified": 1, "reportable": 2}
        min_conf_idx = confidence_order.get((min_confidence or "LOW").upper(), 0)
        min_state_idx = state_order.get((min_state or "observed").lower(), 0)
        output = []
        for record in built.findings:
            if phase and record.phase != phase:
                continue
            confidence = str(record.evidence.get("confidence", "LOW")).upper()
            state = str(record.state or "observed").lower()
            if (confidence_order.get(confidence, 0) >= min_conf_idx
                    and state_order.get(state, 0) >= min_state_idx):
                output.append(asdict(record))
        typer.echo(json.dumps(output, indent=2, sort_keys=True, default=str))
    except Exception as exc:
        log_line("ERROR", str(exc))
        raise typer.Exit(code=1) from exc


@app.command()
def report(
    engagement_id: str = typer.Option(..., "--engagement-id"),
    output: Path | None = typer.Option(
        None, "--output",
        help="Folder for the package (default: <reports_dir>/<engagement-id>), or a single .md / .json file"),
) -> None:
    """Write the handoff package for an engagement: report.md, findings.json and summary.json."""
    import shutil
    try:
        init_schema()
        from redops.config import get_settings as _gs
        from redops.reporting.package import export_engagement

        as_file = output is not None and output.suffix in (".md", ".json")
        files = export_engagement(engagement_id, _gs(), out_dir=None if (output is None or as_file) else output)
        if as_file:
            shutil.copyfile(files["report"] if output.suffix == ".md" else files["findings"], output)
        log_line("DONE", f"Report package: {output if as_file else files['dir']} | "
                         f"findings to work on={files['issues']} | attack-surface facts={files['surface']}")
    except Exception as exc:
        log_line("ERROR", str(exc))
        raise typer.Exit(code=1) from exc


@app.command()
def tui() -> None:
    """Open the operator TUI (OpenTUI front end; needs Bun). Plans, approvals and the audit ledger run in this Python runtime."""
    from redops.tui.launcher import launch
    raise typer.Exit(code=launch())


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
