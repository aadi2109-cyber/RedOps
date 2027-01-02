"""JSON-lines bridge between the OpenTUI front end and the RedOps runtime.

The front end (``redops/tui/opentui``, TypeScript on Bun) starts this module as a child
process and talks to it over stdin/stdout, one JSON object per line:

  request   {"id": 1, "method": "plan", "params": {...}}
  response  {"id": 1, "result": {...}}  or  {"id": 1, "error": "message"}
  push      {"push": "run_finished", "data": {...}}   (no id; sent unprompted)

Everything that matters for safety stays here, in the same code the CLI uses:
the plan and its digest (``preflight``), the scope check, operator approval of gates
(``GateQueue`` -> orchestrator, which records an ApprovalRecord and ledger entry),
cancellation, and the complete/INCOMPLETE verdict. The front end only renders what
this module returns and forwards the operator's keys; it cannot start a run without a
plan digest this bridge issued, and cannot start one whose target is out of scope.

stdout is reserved for the protocol. Anything else that writes to stdout (tools,
libraries, ``print``) is redirected to stderr, which the front end captures.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import traceback
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from uuid import uuid4

from redops.core.context_control import get_override
from redops.tui.state import GateQueue, finding_rows, investigation_rows, status_lines, task_rows

PROTOCOL_VERSION = 1
ACTOR = "operator(tui)"
STREAM_LIMIT = 2000

Writer = Callable[[dict], None]


def _settings():
    from redops.config import get_settings
    return get_settings()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ── event stream ────────────────────────────────────────────────────────────

def describe_event(event, objectives: dict[str, str] | None = None) -> tuple[str, str, str]:
    """(tag, level, text) for one event-bus event, as shown on the Stream page.

    level is one of ok | info | warn | error | gate | operator and drives the colour.
    Unknown event types are shown with their raw type, never dropped. ``objectives`` maps
    objective ids to their descriptions, so objective lines say what the objective is.
    """
    from redops.core import events as E
    from redops.operator_view import classify

    p = event.payload or {}
    t = event.type
    if t == E.SCOPE_REJECTED:
        return "SCOPE:DENY", "error", f"Blocked {p.get('target') or p.get('url') or '?'}: {p.get('reason', '')}".strip()
    if t == E.HTTP_REQUEST_AUTHORIZED:
        return "SCOPE:PASS", "ok", f"{p.get('method', '')} {p.get('url') or p.get('target') or ''} validated against scope".strip()
    if t == E.POLICY_BLOCKED:
        return "POLICY", "warn", f"{p.get('capability', '?')} blocked: {p.get('reason', '')}"
    if t in (E.TASK_STARTED, E.TOOL_STARTED):
        return "EXEC", "info", f"{p.get('capability') or p.get('tool') or '?'} -> {p.get('target', '')}".strip()
    if t in (E.TASK_COMPLETED, E.TASK_FAILED):
        label, kind = classify(str(p.get("status") or ("zero_results" if t == E.TASK_COMPLETED else "tool_error")))
        extra = ""
        if kind == "partial" and p.get("attempted"):
            extra = f" ({p.get('failed')}/{p.get('attempted')} operations failed)"
        elif kind == "ok":
            extra = f" · findings={p.get('finding_count', 0)}"
        elif p.get("reason"):
            extra = f" - {str(p['reason'])[:120]}"
        return "TASK", "ok" if kind == "ok" else ("warn" if kind in ("partial", "blocked") else "error"), \
            f"{p.get('capability', '?')}: {label}{extra}"
    if t in (E.TOOL_COMPLETED, E.TOOL_FAILED):
        return "TOOL", "info" if t == E.TOOL_COMPLETED else "error", f"{p.get('tool', '?')} {'done' if t == E.TOOL_COMPLETED else 'failed'}"
    if t == E.FINDING_CREATED:
        f = p.get("finding", p)
        return "FIND", "warn", f"{str(f.get('severity', 'info')).upper()} {f.get('title', '?')} · {f.get('state', 'observed')}"
    if t == E.FINDING_STATE_CHANGED:
        return "FIND", "info", f"{p.get('finding_id', '?')} -> {p.get('new_state') or p.get('state', '?')}"
    if t == E.GATE_REQUIRED:
        return "GATE:PENDING", "gate", f"{p.get('phase', '?')} awaiting approval: {p.get('reason', '')}".strip()
    if t == E.OPERATOR_APPROVED:
        return "GATE:APPROVED", "operator", f"{p.get('phase', '?')} approved by {p.get('actor', 'operator')}"
    if t == E.OPERATOR_DECLINED:
        return "GATE:DECLINED", "operator", f"{p.get('phase', '?')} declined by {p.get('actor', 'operator')}"
    if t == E.CAPTURE_SILENT:
        return "ASK:PENDING", "gate", (f"{p.get('capability', '?')} capture silent ({p.get('reason', '?')}): "
                                       f"{p.get('detail', '')}").strip()
    if t == E.WORKFLOW_PROPOSED:
        return "WORKFLOW:PENDING", "gate", (f"model proposed workflow {p.get('proposal_id', '?')} "
                                            f"(at most {p.get('max_runs', '?')} runs): awaiting your decision")
    if t == E.OPERATOR_ANSWERED:
        value = f" ({p['value']})" if p.get("value") else ""
        return "ASK:ANSWERED", "operator", f"{p.get('choice', '?')}{value} by {p.get('actor', 'operator')}"
    if t == E.OPERATOR_GUIDED:
        return "STEER", "operator", f"Operator directive: {p.get('instruction', '')}"
    if t == E.OPERATOR_PIVOTED:
        return "STEER", "operator", f"Operator pivot: {p.get('instruction', '')}"
    if t == E.OPERATOR_ABORTED:
        return "CANCEL", "error", f"Cancel requested: {p.get('reason', 'operator')}"
    if t == E.AUDIT_DEGRADED:
        return "AUDIT", "error", f"AUDIT DEGRADED: {p.get('last_error') or p.get('what') or 'writes failing'}"
    if t == E.AUDIT_RECOVERED:
        return "AUDIT", "ok", "audit recovered"
    if t == E.BUDGET_WARNING:
        return "BUDGET", "warn", f"LLM budget warning: ${float(p.get('spent_usd') or 0):.4f} spent"
    if t == E.BUDGET_HALTED:
        return "BUDGET", "error", f"LLM BUDGET HALTED: {p.get('reason') or p.get('halt_reason', '')}"
    if t == E.LLM_COMPLETED and p.get("error"):
        return "AGENT", "error", f"{p.get('model') or 'llm'} call failed: {p['error']}"
    if t in (E.LLM_ROUTED, E.LLM_COMPLETED):
        return "AGENT", "info", f"{p.get('model') or p.get('route') or 'llm'} {'call done' if t == E.LLM_COMPLETED else 'routed'}"
    if t in (E.OBJECTIVE_STARTED, E.OBJECTIVE_COMPLETED, E.OBJECTIVE_FAILED):
        oid = str(p.get("objective_id") or "")
        name = ((objectives or {}).get(oid) or p.get("description") or oid or p.get("title")
                or p.get("name") or "?")
        name = name if len(name) <= 90 else name[:89] + "…"
        failed = t == E.OBJECTIVE_FAILED or str(p.get("status", "")).upper() == "FAILED"
        if failed:
            why = f": {p['reason']}" if p.get("reason") else ""
            return "OBJECTIVE", "error", f"{name} FAILED{why}"
        if t == E.OBJECTIVE_COMPLETED and str(p.get("status", "")).upper() == "SKIPPED":
            why = f" ({p['reason']})" if p.get("reason") else ""
            return "OBJECTIVE", "warn", f"{name} skipped{why}"
        verb = "started" if t == E.OBJECTIVE_STARTED else "completed"
        return "OBJECTIVE", "info", f"{name} {verb}"
    if t == E.INVESTIGATION_COMPLETED:
        fid = str(p.get("finding_id") or "?")[:8]
        if not p.get("playbook"):
            return "INVEST", "info", f"finding {fid}: no playbook applies"
        held = p.get("pending_approvals") or []
        extra = f" · held for approval: {', '.join(held)}" if held else ""
        return "INVEST", "info", f"finding {fid}: playbook {p['playbook']} -> {p.get('new_status', '?')}{extra}"
    if t in (E.GOAL_ACHIEVED, E.GOAL_UNACHIEVED):
        return "GOAL", "ok" if t == E.GOAL_ACHIEVED else "warn", "goal achieved" if t == E.GOAL_ACHIEVED else "goal not achieved"
    if t == E.CAPABILITY_UNAVAILABLE:
        return "EXEC", "warn", f"{p.get('capability', '?')} unavailable: no tool installed"
    return t.upper(), "info", json.dumps(p, default=str)[:160]


# ── kill chain ──────────────────────────────────────────────────────────────

def phase_rows(phases: list[str], tasks: list[dict], pending_gates: list[dict], approvals: list[dict],
               finished: bool = False) -> list[dict]:
    """Kill-chain rows for the Cockpit, derived from task states (the runtime does not
    publish phase events). state: QUEUED | RUNNING | GATE | DONE | DECLINED | SKIPPED
    (no task ran in the phase although a later phase, or the whole run, finished).
    ``pending_gates`` must be the gates still waiting for the operator: a gate the operator
    already answered is never shown as GATE again. A declined phase whose tasks were only
    blocked (none ran) is DECLINED, not DONE. ``incomplete`` is True when any task in the phase was partial, failed, timed out,
    cancelled or blocked, so a phase is never shown as cleanly done when it was not."""
    from redops.core.capability_registry import CAPABILITY_REGISTRY

    by_phase: dict[str, list[dict]] = {p: [] for p in phases}
    for t in tasks:
        cap = CAPABILITY_REGISTRY.get(t.get("capability") or "")
        if cap is not None:
            by_phase.setdefault(cap.phase, []).append(t)
    gated = {str(g.get("phase")) for g in pending_gates}
    last_decision: dict[str, str] = {}
    for a in approvals:
        last_decision[str(a.get("phase"))] = str(a.get("decision"))
    declined = {ph for ph, d in last_decision.items() if d == "declined"}
    rows = []
    for phase, ts in by_phase.items():
        kinds = [t.get("kind") for t in ts]
        if phase in gated:
            state = "GATE"
        elif "running" in kinds:
            state = "RUNNING"
        elif phase in declined and not any(k == "ok" for k in kinds):
            state = "DECLINED"
        elif ts:
            state = "DONE"
        else:
            state = "QUEUED"
        bad = [t for t in ts if t.get("kind") not in ("ok", "running")]
        starts = sorted(t["started_at"] for t in ts if t.get("started_at"))
        ends = sorted(t["finished_at"] for t in ts if t.get("finished_at"))
        rows.append({"phase": phase, "state": state, "tasks": len(ts), "incomplete": bool(bad),
                     "problems": len(bad), "started_at": starts[0] if starts else "",
                     "finished_at": ends[-1] if ends and state == "DONE" else ""})
    last = max((i for i, r in enumerate(rows) if r["tasks"]), default=-1)
    for i, r in enumerate(rows):
        if r["state"] == "QUEUED" and (finished or i < last):
            r["state"] = "SKIPPED"
    return rows


# ── bridge ──────────────────────────────────────────────────────────────────

@dataclass
class Run:
    engagement_id: str
    target: str
    scope_path: str
    runbook: str
    goal: str
    status: str = "running"            # running | <summary status>
    outcome: str = ""                  # complete | INCOMPLETE | failed
    reasons: list[str] = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    started_at: str = field(default_factory=_now)
    finished_at: str = ""
    state: Any = None
    stream: deque = field(default_factory=lambda: deque(maxlen=STREAM_LIMIT))
    seq: int = 0
    scope_denials: int = 0
    objectives: dict[str, str] = field(default_factory=dict)   # objective id -> description
    context_budget: int | None = None  # tokens the operator chose at plan time (None = automatic)
    workflow: Any = None               # the validated workflow file the operator attached (None = none)
    knowledge: list[str] = field(default_factory=list)   # knowledge packs the operator chose
    tool_pins: dict[str, str] = field(default_factory=dict)   # capability_id -> tool_id the operator pinned
    cookie_seeded: bool = False        # a session cookie was attached (the value itself is never kept here)
    no_llm: bool = False               # the operator switched the run to call no model (REDOPS_LLM_ENABLED=false)


class Bridge:
    """Request handlers. ``write`` sends a push message; ``run_fn`` is
    ``redops.runtime.run_engagement`` unless a test replaces it."""

    def __init__(self, write: Writer, run_fn: Callable[..., dict] | None = None) -> None:
        self.write = write
        self.run_fn = run_fn
        self.gates = GateQueue()
        self._orchestrators: dict[str, Any] = {}   # engagement id -> orchestrator, while it runs
        self.runs: dict[str, Run] = {}
        self._plans: dict[str, tuple[dict, Any]] = {}   # digest -> (form values, PreflightPlan)
        self._lock = threading.RLock()
        self._schema_ready = False
        self._schema_lock = threading.Lock()
        import os
        self._base_knowledge = os.environ.get("REDOPS_KNOWLEDGE_PACKS")   # what the process was started with
        self._base_llm_enabled = os.environ.get("REDOPS_LLM_ENABLED")     # what the process was started with

    def _ensure_schema(self) -> None:
        """Migrate the stores once, before any reader or run touches them. The UI polls from
        its own thread while a run starts, so this must never run twice at the same time."""
        with self._schema_lock:
            if not self._schema_ready:
                from redops.runtime import init_schema
                init_schema()
                self._schema_ready = True

    # dispatch -------------------------------------------------------------
    def handle(self, msg: dict) -> dict:
        mid = msg.get("id")
        method = str(msg.get("method", ""))
        fn = getattr(self, f"m_{method}", None)
        if fn is None:
            return {"id": mid, "error": f"unknown method {method!r}"}
        try:
            return {"id": mid, "result": fn(**(msg.get("params") or {}))}
        except Exception as exc:  # every failure goes back to the operator, never swallowed
            traceback.print_exc(file=sys.stderr)
            return {"id": mid, "error": f"{type(exc).__name__}: {exc}"}

    # methods --------------------------------------------------------------
    def m_hello(self) -> dict:
        s = _settings()
        return {"protocol": PROTOCOL_VERSION, "version": _version(), "operator_log": str(s.operator_log_path),
                "database": str(s.database_path), "actor": ACTOR}

    def m_engagements(self) -> list[dict]:
        from redops.models import EngagementRecord
        self._ensure_schema()
        rows = []
        for e in EngagementRecord.select().order_by(EngagementRecord.id.desc()):  # type: ignore[attr-defined]
            meta = json.loads(e.metadata_json or "{}")
            run = self.runs.get(e.engagement_id)
            rows.append({"engagement_id": e.engagement_id, "target": e.name,
                         "runbook": str(meta.get("runbook_id", "")),
                         "status": run.status if run else (e.status or ""),
                         "outcome": run.outcome if run else "", "live": bool(run)})
        known = {r["engagement_id"] for r in rows}
        for run in self.runs.values():   # a run that has not been persisted yet
            if run.engagement_id not in known:
                rows.insert(0, {"engagement_id": run.engagement_id, "target": run.target, "runbook": run.runbook,
                                "status": run.status, "outcome": run.outcome, "live": True})
        return rows

    def m_runbooks(self) -> list[dict]:
        from redops.runbooks.library import RUNBOOKS
        return [{"id": r.id, "name": r.name, "description": r.description, "opsec_level": r.opsec_level,
                 "phases": list(r.phases), "gates": list(r.gates)} for r in RUNBOOKS.values()]

    def m_scope_preview(self, path: str) -> dict:
        from redops.main import load_scope
        p = Path(path).expanduser()
        if not p.is_file():
            raise FileNotFoundError(f"scope file not found: {path}")
        sd = load_scope(p)
        return {"path": str(p), "text": p.read_text(encoding="utf-8"),
                "domains": sd.domains, "cidr_ranges": sd.cidr_ranges, "allowed_ports": sd.allowed_ports,
                "denied_domains": sd.denied_domains, "denied_cidr_ranges": sd.denied_cidr_ranges,
                "enforce_ports": bool(_settings().scope_enforce_ports)}

    def m_context_limits(self) -> dict:
        """What the planning-context budget may be for the configured model: the form's slider range."""
        from redops.llm.model_profile import context_limits
        return context_limits(_settings()).to_dict()

    def m_extensions(self) -> dict:
        """What the new-run form can offer: installed workflows and the knowledge packs that load."""
        from redops.knowledge.packs import discover
        from redops.workflows import registry as wf_registry

        wfs = wf_registry.load_registry()
        cat = discover()
        return {"workflows": [{"id": w.id, "name": w.name, "source": w.source} for w in wfs.workflows.values()],
                "workflow_errors": [msg for _, msg in wfs.errors],
                "knowledge": sorted(cat.packs), "knowledge_errors": list(cat.errors)}

    def m_adapters(self) -> dict:
        """Capabilities with more than one installed adapter, default first: what the new-run
        form's adapter-pin field may name. A capability with one (or zero) adapters isn't worth
        pinning and is left out."""
        from redops.core.plugin_registry import PluginRegistry

        registry = PluginRegistry.get_instance()
        out: dict[str, list[dict]] = {}
        for cap_id in registry.list_capabilities(installed_only=True):
            tools = registry.tools_for(cap_id)
            if len(tools) > 1:
                out[cap_id] = [{"tool_id": m.tool_id, "default": i == 0} for i, m in enumerate(tools)]
        return {"capabilities": out}

    @staticmethod
    def _validate_tool_pins(pins: dict[str, str]) -> None:
        """Raise ValueError naming the first capability/tool that isn't a real, currently
        installed and opsec-eligible pin. Called at plan time, so a bad pin is caught before
        the operator ever confirms it."""
        from redops.core.capability_registry import CAPABILITY_REGISTRY
        from redops.core.plugin_registry import PluginRegistry

        registry = PluginRegistry.get_instance()
        for cap_id, tool_id in pins.items():
            if cap_id not in CAPABILITY_REGISTRY:
                raise ValueError(f"unknown capability {cap_id!r} in adapter pins")
            choices = [m.tool_id for m in registry.tools_for(cap_id)]
            if tool_id not in choices:
                raise ValueError(
                    f"{tool_id!r} is not an installed tool for {cap_id!r}; choices: {', '.join(choices) or '(none)'}")

    @staticmethod
    def _bind_workflow(path: str, options: list[str] | str | None):
        """The workflow file named in the form, validated and bound to its NAME=VALUE options (None = none)."""
        from redops.workflows.loader import WorkflowError, load_file
        from redops.workflows.options import OptionError, bind, parse_assignments

        pairs = options.split() if isinstance(options, str) else [str(o) for o in (options or [])]
        if not path.strip():
            if pairs:
                raise ValueError("workflow options need a workflow file")
            return None
        try:
            return bind(load_file(Path(path.strip()).expanduser()), parse_assignments(pairs), from_text=True)
        except (WorkflowError, OptionError) as exc:
            raise ValueError(str(exc)) from exc

    def _apply_knowledge(self, names: list[str]) -> list[str]:
        """Make ``names`` the REDOPS_KNOWLEDGE_PACKS of this process (none = what the process started with), so the
        plan the operator sees and the run that recomputes it agree. An unknown pack is an error, never skipped."""
        import os

        from redops.config import get_settings
        from redops.knowledge.packs import KnowledgeError, parse_names, select_names

        names = parse_names(",".join(names))
        if names:
            os.environ["REDOPS_KNOWLEDGE_PACKS"] = ",".join(names)
        elif self._base_knowledge is None:
            os.environ.pop("REDOPS_KNOWLEDGE_PACKS", None)
        else:
            os.environ["REDOPS_KNOWLEDGE_PACKS"] = self._base_knowledge
        get_settings.cache_clear()
        try:
            select_names(names)
        except KnowledgeError as exc:
            raise ValueError(str(exc)) from exc
        return names

    def _apply_no_llm(self, no_llm: bool) -> bool:
        """Make ``no_llm`` the REDOPS_LLM_ENABLED of this process (unset = what the process
        started with), so the plan the operator sees and the run that recomputes it agree. Mirrors
        the CLI's ``--no-llm`` (``redops.main._apply_no_llm``), but also restores the prior value
        when a later plan turns the model back on, since this process serves more than one run."""
        import os

        from redops.config import get_settings

        if no_llm:
            os.environ["REDOPS_LLM_ENABLED"] = "false"
        elif self._base_llm_enabled is None:
            os.environ.pop("REDOPS_LLM_ENABLED", None)
        else:
            os.environ["REDOPS_LLM_ENABLED"] = self._base_llm_enabled
        get_settings.cache_clear()
        return bool(no_llm)

    @staticmethod
    def _apply_context_budget(tokens: int | None) -> int | None:
        """Make ``tokens`` the REDOPS_CONTEXT_BUDGET_TOKENS of this process (None = automatic), so the
        plan the operator sees and the run that recomputes it agree. Returns the clamped value."""
        import os

        from redops.config import get_settings
        from redops.llm.model_profile import clamp_budget, context_limits

        if tokens is None:
            os.environ.pop("REDOPS_CONTEXT_BUDGET_TOKENS", None)
            get_settings.cache_clear()
            return None
        if isinstance(tokens, bool) or not isinstance(tokens, int) or tokens <= 0:
            raise ValueError("context budget must be a positive number of tokens, or empty for automatic")
        value = clamp_budget(tokens, context_limits(get_settings()))
        os.environ["REDOPS_CONTEXT_BUDGET_TOKENS"] = str(value)
        get_settings.cache_clear()
        return value

    def m_plan(self, target: str, scope: str, runbook: str = "full-pentest", goal: str = "",
               context_budget: int | None = None, workflow: str = "",
               workflow_options: list[str] | str | None = None, knowledge: list[str] | str | None = None,
               tool_pins: list[str] | str | None = None, cookie: str = "", no_llm: bool = False) -> dict:
        """Build the preflight plan for the form values. No traffic is sent."""
        from redops.main import load_scope
        from redops.preflight import build_preflight
        from redops.runbooks.library import get_runbook
        from redops.workflows.options import OptionError, parse_assignments

        if not target.strip() or not scope.strip():
            raise ValueError("target and scope file are required")
        no_llm = bool(no_llm)
        self._apply_no_llm(no_llm)
        wf = self._bind_workflow(str(workflow or ""), workflow_options)
        packs = self._apply_knowledge(knowledge.split(",") if isinstance(knowledge, str) else list(knowledge or []))
        applied = self._apply_context_budget(context_budget)
        pin_items = tool_pins.split() if isinstance(tool_pins, str) else [str(p) for p in (tool_pins or [])]
        try:
            pins = parse_assignments(pin_items)
        except OptionError as exc:
            raise ValueError(str(exc)) from exc
        self._validate_tool_pins(pins)
        cookie = str(cookie or "").strip()
        settings = _settings()
        values: dict[str, Any] = {"target": target.strip(), "scope": scope.strip(), "runbook": runbook.strip() or "full-pentest",
                  "goal": goal.strip(), "context_budget": applied, "workflow": wf, "knowledge": packs,
                  "tool_pins": pins, "cookie": cookie, "no_llm": no_llm}
        plan = build_preflight(target=values["target"], scope_definition=load_scope(Path(values["scope"])),
                               runbook=get_runbook(values["runbook"]), settings=settings,
                               enforce_ports=settings.scope_enforce_ports, workflow=wf,
                               tool_pins=pins, cookie_seeded=bool(cookie))
        with self._lock:
            self._plans[plan.digest] = (values, plan)
        return {"plan": plan.to_dict(), "text": plan.render(), "digest": plan.digest,
                "requires_confirmation": plan.requires_confirmation, "target_in_scope": plan.target_in_scope}

    def m_start(self, digest: str, confirmed: bool = False) -> dict:
        """Start the run for a plan this bridge issued. ``confirmed`` is the operator's
        explicit confirmation in the plan modal; active plans refuse to start without it.
        The runtime recomputes the plan and refuses again if the digest no longer matches."""
        from redops.preflight import Confirmation

        self._ensure_schema()
        with self._lock:
            entry = self._plans.get(digest)
            if entry is None:
                raise ValueError("unknown plan: build the plan again and review it before starting")
            values, plan = entry
            if not plan.target_in_scope:
                raise ValueError(f"target is out of scope: {plan.target_rejection}")
            if plan.requires_confirmation and not confirmed:
                raise ValueError("this plan sends traffic to the target and needs explicit confirmation")
            if any(r.status == "running" for r in self.runs.values()):
                raise ValueError("an engagement is already running")
            del self._plans[digest]   # one confirmation starts one run
            eid = f"eng-{uuid4().hex[:8]}"
            pins = dict(values.get("tool_pins") or {})
            cookie = str(values.get("cookie") or "")
            run = Run(eid, values["target"], values["scope"], values["runbook"], values["goal"],
                      context_budget=values.get("context_budget"), workflow=values.get("workflow"),
                      knowledge=list(values.get("knowledge") or []), tool_pins=pins, cookie_seeded=bool(cookie),
                      no_llm=bool(values.get("no_llm")))
            self._apply_context_budget(run.context_budget)   # another plan may have changed it since
            self._apply_knowledge(run.knowledge)
            self._apply_no_llm(run.no_llm)
            from redops.core.engagement_overrides import set_seed_cookie, set_tool_pins
            set_tool_pins(eid, pins)
            set_seed_cookie(eid, cookie)
            from redops.operator_view import EngagementState
            run.state = EngagementState(eid)
            self.runs[eid] = run
        confirmation = Confirmation(plan.digest, ACTOR) if confirmed else None
        threading.Thread(target=self._run, args=(run, confirmation), name=f"run-{eid}", daemon=True).start()
        return {"engagement_id": eid}

    def m_set_context_budget(self, engagement_id: str, tokens: int) -> dict:
        """Change the planning-context budget of a running engagement. It applies from the agent's next
        iteration, only changes how much finding data the model is shown, and is written to the audit
        ledger with the old and new value."""
        from redops.core.context_control import get_override, set_override
        from redops.kernel.ledger import Ledger
        from redops.llm.model_profile import clamp_budget, context_limits

        run = self.runs.get(engagement_id)
        if run is None or run.status != "running":
            raise ValueError("the context budget can be changed while an engagement is running in this session")
        if isinstance(tokens, bool) or not isinstance(tokens, int) or tokens <= 0:
            raise ValueError("context budget must be a positive number of tokens")
        settings = _settings()
        limits = context_limits(settings)
        new = clamp_budget(tokens, limits)
        old = get_override(engagement_id) or run.context_budget
        set_override(engagement_id, new)
        Ledger(settings.operator_log_path).emit(
            "context_budget_changed", engagement_id=engagement_id, actor=ACTOR,
            old_budget=old, new_budget=new, requested_budget=tokens, floor=limits.floor, ceiling=limits.ceiling)
        return {"tokens": new, "clamped": new != tokens, "previous": old,
                "floor": limits.floor, "ceiling": limits.ceiling}

    def m_snapshot(self, engagement_id: str) -> dict:
        from redops.preflight import planned_stages
        from redops.runbooks.library import RUNBOOKS

        run = self.runs.get(engagement_id)
        findings = finding_rows(self._findings(engagement_id))
        sev: dict[str, int] = {}
        for r in findings:
            sev[r[1].lower()] = sev.get(r[1].lower(), 0) + 1
        out: dict[str, Any] = {
            "engagement_id": engagement_id,
            "findings": [{"priority": round(s, 3), "severity": sv, "type": ft, "title": ti, "state": st, "target": tg}
                         for s, sv, ft, ti, st, tg in findings],
            "severity_counts": sev,
            # findings no playbook applies to were not investigated: not listed as investigations
            "investigations": [dict(zip(("finding", "playbook", "status", "steps", "awaiting"), r))
                               for r in investigation_rows(Path(_settings().operator_log_path), engagement_id)
                               if r[1] and r[1] != "None"],
            "gates": [{"phase": g.phase, "reason": g.reason} for g in self.gates.pending(engagement_id)],
            "questions": self._questions(engagement_id),
            "proposals": self._proposals(engagement_id),
            "live": run is not None,
        }
        meta = self._meta(engagement_id)
        runbook_id = run.runbook if run else meta.get("runbook_id", "")
        rb = RUNBOOKS.get(runbook_id)
        target = run.target if run else meta.get("target", "")
        # The stages and gates the plan showed for this target: phases with nothing to run
        # for the target type are not listed, and gates include the always-gated phases.
        stages, stage_gates = planned_stages(rb, target) if rb and target else (list(rb.phases) if rb else [], [])
        out.update({"target": target, "runbook": runbook_id,
                    "goal": run.goal if run else meta.get("goal", ""),
                    "scope_path": run.scope_path if run else "",
                    "runbook_gates": stage_gates,
                    "report": (run.summary.get("report") or "") if run else "",
                    "report_md": (run.summary.get("report_md") or "") if run else "",
                    "report_error": (run.summary.get("report_error") or "") if run else "",
                    "context_budget": (get_override(engagement_id) or run.context_budget) if run else None,
                    "no_llm": run.no_llm if run else False})
        if run is not None and run.state is not None:
            snap = run.state.snapshot()
            out.update({
                "status": run.status, "outcome": run.outcome, "reasons": run.reasons,
                "started_at": run.started_at, "finished_at": run.finished_at,
                "tasks": [dict(zip(("capability", "label", "kind", "findings", "ops", "detail"), r))
                          for r in task_rows(run.state)],
                "counts": snap["counts"], "status_lines": status_lines(run.state),
                "budget": snap["budget"], "audit": snap["audit"], "approvals": snap["approvals"],
                "cancel_requested": snap["cancel_requested"], "scope_denials": run.scope_denials,
                "events": run.seq,
                # pending gates come from the queue the operator answers, so an answered or
                # re-raised gate of a decided phase never shows as waiting
                "phases": phase_rows(stages, snap["tasks"], out["gates"],
                                     snap["approvals"], finished=run.status != "running"),
            })
        else:
            out.update({"status": meta.get("status", ""), "outcome": "", "reasons": [], "tasks": [], "counts": {},
                        "status_lines": [], "approvals": [], "cancel_requested": "", "scope_denials": 0,
                        "events": 0, "budget": None, "audit": None,
                        "phases": [{"phase": p, "state": "UNKNOWN", "tasks": 0, "incomplete": False, "problems": 0,
                                    "started_at": "", "finished_at": ""} for p in stages]})
        return out

    def m_stream(self, engagement_id: str, after: int = 0, limit: int = 500) -> dict:
        """Events of a live run with seq > after. Past runs fall back to their ledger lines."""
        run = self.runs.get(engagement_id)
        if run is None:
            return {"live": False, "seq": 0, "events": self._ledger_lines(engagement_id, limit)}
        with self._lock:
            evs = [e for e in run.stream if e["seq"] > after][-limit:]
            return {"live": True, "seq": run.seq, "events": evs}

    def m_decide(self, engagement_id: str, phase: str, approve: bool) -> dict:
        ok = self.gates.decide(engagement_id, phase, bool(approve), actor=ACTOR)
        if not ok:
            raise ValueError(f"no gate pending for {phase}")
        return {"phase": phase, "decision": "approved" if approve else "declined", "actor": ACTOR}

    def m_answer(self, engagement_id: str, question_id: str, choice: str, value: str = "") -> dict:
        """Operator answer to a question the run is waiting on (silent capture: wait,
        import_har with a path inside the capture directory, skip, abort)."""
        orch = self._orchestrators.get(engagement_id)
        if orch is None:
            raise ValueError("no question is pending: the engagement is not running in this session")
        ans = orch.answer_question(question_id, choice, value, actor=ACTOR)
        return ans.to_dict()

    def m_proposal_decide(self, engagement_id: str, proposal_id: str, approve: bool, sha256: str = "") -> dict:
        """Operator decision on a workflow the model proposed during a run: install it (the model can call it from
        its next action) or reject it. ``sha256`` is the hash of the file the operator was shown; if the file
        changed since, nothing is installed."""
        from redops.kernel.ledger import Ledger
        from redops.workflows import registry as wf_registry
        from redops.workflows.loader import WorkflowError

        audit = Ledger(_settings().operator_log_path).emit
        try:
            if approve:
                wf_registry.approve(proposal_id, actor=ACTOR, audit=audit, expect_sha256=str(sha256 or ""))
            else:
                wf_registry.reject(proposal_id, actor=ACTOR, audit=audit)
        except WorkflowError as exc:
            raise ValueError(str(exc)) from exc
        return {"proposal_id": proposal_id, "decision": "approved" if approve else "rejected", "actor": ACTOR}

    def m_cancel(self, engagement_id: str) -> dict:
        run = self.runs.get(engagement_id)
        if run is None or run.state is None or run.status != "running" or not run.state.request_cancel("operator (tui)"):
            raise ValueError("nothing running to cancel")
        return {"cancel_requested": True}

    def m_steer(self, engagement_id: str, instruction: str) -> dict:
        """Operator guidance for the next planning step (same event as ``redops guide``)."""
        from redops.core.event_bus import EventBus
        from redops.core.events import OPERATOR_GUIDED, Event

        run = self.runs.get(engagement_id)
        if run is None or run.status != "running":
            raise ValueError("steering needs an engagement running in this session")
        if not instruction.strip():
            raise ValueError("empty instruction")
        EventBus.get_instance().publish(Event(type=OPERATOR_GUIDED, engagement_id=engagement_id,
                                              publisher="tui", payload={"instruction": instruction.strip(),
                                                                         "actor": ACTOR}))
        return {"sent": True}

    _EVIDENCE_CAP = 3000

    def m_findings(self, engagement_id: str) -> dict:
        """The engagement's findings the way the handoff report groups them: issues to work on
        (confirmed first) and plain attack-surface facts, each with its evidence and how to look again."""
        from redops.reporting.package import build_report, package_dir
        from redops.reporting.report import finding_dict
        if not engagement_id:
            raise ValueError("no engagement selected")
        settings = _settings()
        report, _ = build_report(engagement_id, settings, findings=self._findings(engagement_id), audit={})

        def row(f) -> dict:
            d = finding_dict(f)
            blob = json.dumps(d.pop("evidence"), indent=2, default=str)
            d["evidence_text"] = blob[:self._EVIDENCE_CAP]
            d["evidence_truncated"] = len(blob) > self._EVIDENCE_CAP
            d["short_id"] = f.short_id
            d["location"] = f.location
            return d

        return {"engagement_id": engagement_id, "issues": [row(f) for f in report.issues],
                "surface": [row(f) for f in report.surface], "run": report.run,
                "not_covered": report.not_covered[:25], "dir": str(package_dir(settings, engagement_id))}

    def m_export(self, engagement_id: str) -> dict:
        """Write report.md, findings.json and summary.json for the engagement and return their paths."""
        from redops.reporting.package import export_engagement
        if not engagement_id:
            raise ValueError("no engagement selected")
        return export_engagement(engagement_id, _settings(), findings=self._findings(engagement_id))

    def m_audit(self, engagement_id: str = "") -> dict:
        """Ledger verification plus, for a live run, its audit health and approval records."""
        from redops.kernel.ledger import verify_ledger

        path = Path(_settings().operator_log_path)
        report = verify_ledger(path).to_dict() if path.exists() else {
            "ok": True, "records": 0, "legacy_lines": 0, "errors": [], "head_checked": False, "missing": True}
        out: dict[str, Any] = {"path": str(path), "verification": report, "health": None, "approvals": [],
               "summary_audit": None}
        run = self.runs.get(engagement_id) if engagement_id else None
        if run is not None and run.state is not None:
            snap = run.state.snapshot()
            out["health"] = snap["audit"]
            out["approvals"] = snap["approvals"]
            out["summary_audit"] = run.summary.get("audit")
        return out

    # internals ------------------------------------------------------------
    def _run(self, run: Run, confirmation) -> None:
        from redops.main import load_scope
        from redops.operator_view import verdict

        run_fn = self.run_fn
        if run_fn is None:
            from redops.runtime import run_engagement
            run_fn = run_engagement
        self.write({"push": "run_started", "data": {"engagement_id": run.engagement_id}})
        extra = {"workflow": run.workflow} if run.workflow is not None else {}
        try:
            summary = run_fn(
                **extra,
                target=run.target, scope_definition=load_scope(Path(run.scope_path)),
                scope_path=Path(run.scope_path), runbook=run.runbook, goal=run.goal,
                engagement_id=run.engagement_id, confirmation=confirmation, state=run.state,
                gate_handler=lambda e, orch: self._on_gate(run, e, orch),
                question_handler=lambda e, orch: self._on_question(run, e, orch),
                proposal_handler=lambda e: self._on_proposal(run, e),
                event_printer=lambda e: self._on_event(run, e),
            )
            outcome, reasons = verdict(summary, run.state)
            with self._lock:
                run.summary, run.outcome, run.reasons = summary, outcome, reasons
                run.status = str(summary.get("status", "finished"))
        except Exception as exc:
            traceback.print_exc(file=sys.stderr)
            with self._lock:
                run.status, run.outcome, run.reasons = "failed", "failed", [f"{type(exc).__name__}: {exc}"]
        run.finished_at = _now()
        from redops.core.context_control import clear_override
        from redops.core.engagement_overrides import clear_all as clear_engagement_overrides
        clear_override(run.engagement_id)
        clear_engagement_overrides(run.engagement_id)
        self.gates.discard(run.engagement_id)   # nothing is waiting on a gate once the run has returned
        self._orchestrators.pop(run.engagement_id, None)
        self.write({"push": "run_finished", "data": {"engagement_id": run.engagement_id, "status": run.status,
                                                     "outcome": run.outcome, "reasons": run.reasons,
                                                     "report": run.summary.get("report"),
                                                     "report_md": run.summary.get("report_md")}})

    def _on_gate(self, run: Run, event, orchestrator) -> None:
        p = event.payload or {}
        phase = str(p.get("phase", p.get("reason", "?")))
        self.gates.raise_gate(event.engagement_id or run.engagement_id, phase, str(p.get("reason", "")), orchestrator)
        self.write({"push": "gate", "data": {"engagement_id": run.engagement_id, "phase": phase,
                                             "reason": str(p.get("reason", ""))}})

    def _on_question(self, run: Run, event, orchestrator) -> None:
        """The run asks the operator (silent capture). The run thread does not block here:
        the task waits in the engine until ``m_answer`` records the answer."""
        with self._lock:
            self._orchestrators[run.engagement_id] = orchestrator
        self.write({"push": "question", "data": {"engagement_id": run.engagement_id, **(event.payload or {})}})

    def _on_proposal(self, run: Run, event) -> None:
        """The model proposed a workflow. The run does not wait: the proposal is pushed to the cockpit and
        decided with ``m_proposal_decide`` (or later with ``redops workflow approve``)."""
        self.write({"push": "proposal", "data": {"engagement_id": run.engagement_id, **(event.payload or {})}})

    def _proposals(self, engagement_id: str) -> list[dict]:
        """Workflows the model proposed in this engagement that are still waiting for the operator."""
        from redops.workflows import registry as wf_registry
        rows = []
        for prop in wf_registry.list_proposals():
            if prop.engagement_id != engagement_id or prop.workflow is None:
                continue
            from redops.workflows.model import Agent, Step, walk
            steps = list(walk(prop.workflow.steps))
            rows.append({"proposal_id": prop.id, "name": prop.workflow.name, "sha256": prop.workflow.sha256,
                         "max_runs": prop.workflow.max_runs,
                         "capabilities": sorted({n.capability for n in steps if isinstance(n, Step)}),
                         "agents": sum(1 for n in steps if isinstance(n, Agent))})
        return rows

    def _questions(self, engagement_id: str) -> list[dict]:
        orch = self._orchestrators.get(engagement_id)
        if orch is None:
            return []
        return [q.to_dict() for q in orch.operator_input.pending(engagement_id)]

    def _on_event(self, run: Run, event) -> None:
        from redops.core.events import OBJECTIVE_STARTED, SCOPE_REJECTED
        if event.engagement_id not in ("", run.engagement_id):
            return
        if event.type == OBJECTIVE_STARTED and (event.payload or {}).get("objective_id"):
            run.objectives[str(event.payload["objective_id"])] = str(event.payload.get("description") or "")
        tag, level, text = describe_event(event, run.objectives)
        with self._lock:
            run.seq += 1
            if event.type == SCOPE_REJECTED:
                run.scope_denials += 1
            run.stream.append({"seq": run.seq, "at": _now(), "tag": tag, "level": level, "text": text,
                               "type": event.type})

    def _findings(self, engagement_id: str) -> list[dict]:
        from redops.core.memory_manager import MemoryManager
        from redops.persistence import KERNEL, store_path
        return MemoryManager(db_path=store_path(_settings(), KERNEL)).get_findings(engagement_id=engagement_id)

    def _meta(self, engagement_id: str) -> dict:
        try:
            from redops.models import EngagementRecord
            self._ensure_schema()
            e = EngagementRecord.get_or_none(EngagementRecord.engagement_id == engagement_id)
        except Exception:
            return {}
        if e is None:
            return {}
        meta = json.loads(e.metadata_json or "{}")
        return {"runbook_id": meta.get("runbook_id", ""), "target": e.name, "status": e.status or "",
                "goal": meta.get("goal_description", "")}

    def _ledger_lines(self, engagement_id: str, limit: int) -> list[dict]:
        path = Path(_settings().operator_log_path)
        if not path.exists():
            return []
        out = []
        for line in path.read_text(encoding="utf-8").splitlines():
            if engagement_id not in line:
                continue
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            ev = str(d.get("event", "?"))
            level = "error" if ev in ("policy_blocked", "audit_gap", "http_request_rejected") else (
                "gate" if ev == "gate_decision" else "info")
            text = " ".join(f"{k}={v}" for k, v in d.items()
                            if k not in ("schema", "seq", "prev_hash", "hash", "event", "timestamp",
                                         "engagement_id", "plan"))[:200]
            out.append({"seq": d.get("seq", 0), "at": d.get("timestamp", ""), "tag": ev.upper(), "level": level,
                        "text": text, "type": ev})
        return out[-limit:]


def _version() -> str:
    try:
        from importlib.metadata import version
        return version("redops")
    except Exception:
        return "dev"


# ── process entry point ─────────────────────────────────────────────────────

def serve(stdin, out) -> None:
    lock = threading.Lock()

    def write(obj: dict) -> None:
        line = json.dumps(obj, default=str)
        with lock:
            out.write(line + "\n")
            out.flush()

    bridge = Bridge(write)
    write({"push": "ready", "data": {"protocol": PROTOCOL_VERSION}})
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            write({"id": None, "error": f"bad json: {exc}"})
            continue
        if msg.get("method") == "shutdown":
            write({"id": msg.get("id"), "result": {"bye": True}})
            break
        write(bridge.handle(msg))
    # stop any running engagement cleanly when the UI goes away
    for run in bridge.runs.values():
        if run.status == "running" and run.state is not None:
            run.state.request_cancel("operator (tui closed)")


def main() -> None:
    # Keep the real stdout for the protocol; everything else that prints goes to stderr.
    proto = os.fdopen(os.dup(1), "w", encoding="utf-8", buffering=1)
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    serve(sys.stdin, proto)


if __name__ == "__main__":
    main()
