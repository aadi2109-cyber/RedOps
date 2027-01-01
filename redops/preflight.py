"""
preflight.py — what an engagement will do, computed before anything runs.

``build_preflight`` is pure: it reads the scope, runbook, capability registry and
settings and sends nothing. The operator sees the same ``PreflightPlan`` from the CLI
(``redops plan`` / ``redops start``) and the TUI, confirms it, and the runtime then
re-computes it and refuses to start unless the confirmation names the same plan digest,
so what was approved is exactly what runs.

Active vs passive: a capability whose minimum opsec level is SILENT only queries
passive sources (public DNS/CT data, the NVD) and is passive; everything else sends
traffic to the target and is active. A plan with any active capability requires
explicit operator confirmation.
"""
from __future__ import annotations

from types import SimpleNamespace

import hashlib
import ipaddress
import json
from dataclasses import asdict, dataclass, field

from redops.core.capability_registry import CAPABILITY_REGISTRY
from redops.core.opsec import OPSEC_LEVELS
from redops.core.policy import GATED_PHASES
from redops.core.scope_gate import ScopeGate
from redops.core.target import TARGET_CAPABILITY_MAP, detect_target_type


class ConfirmationRequired(RuntimeError):
    """An engagement with active probes was started without operator confirmation."""

    def __init__(self, plan: "PreflightPlan", message: str = "") -> None:
        super().__init__(message or "operator confirmation required for active probes")
        self.plan = plan


@dataclass(frozen=True)
class Confirmation:
    """The operator's confirmation of one specific plan."""
    plan_digest: str
    confirmed_by: str = "operator"


@dataclass
class CapabilityPlan:
    id: str
    name: str
    phase: str
    active: bool
    noise: str
    gated: bool
    ports: str            # effective ports the capability may touch, human readable
    blocked: str = ""     # why policy would stop it as configured, if it would


@dataclass
class PhasePlan:
    phase: str
    gated: bool
    active: bool
    capabilities: list[CapabilityPlan] = field(default_factory=list)


@dataclass
class PreflightPlan:
    target: str
    target_type: str
    runbook_id: str
    runbook_name: str
    opsec_level: str
    scope: dict
    target_in_scope: bool
    target_rejection: str
    effective_hosts: list[str]
    phases: list[PhasePlan]
    gates: list[str]
    requires_confirmation: bool
    budget: dict
    audit: dict
    warnings: list[str]
    digest: str = ""
    llm_enabled: bool = True
    context: dict = field(default_factory=dict)   # the planning-context budget the model will get
    workflow: dict = field(default_factory=dict)  # a workflow file the operator attached (its hash is in the digest)
    knowledge: list = field(default_factory=list) # knowledge packs the model will read (their hashes are in the digest)
    tool_pins: dict = field(default_factory=dict)  # capability_id -> tool_id the operator pinned, default tool first
    cookie_seeded: bool = False   # the operator attached a session cookie; never the value itself, here or in the digest

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def active_capabilities(self) -> list[CapabilityPlan]:
        return [c for p in self.phases for c in p.capabilities if c.active]

    @property
    def blocked(self) -> list[CapabilityPlan]:
        return [c for p in self.phases for c in p.capabilities if c.blocked]

    def render(self) -> str:
        sc = self.scope
        lines = [
            f"ENGAGEMENT PLAN  target={self.target} ({self.target_type})  "
            f"runbook={self.runbook_id}  opsec={self.opsec_level}",
            f"  authorized scope : domains={sc['domains'] or '-'}  cidr={sc['cidr_ranges'] or '-'}  "
            f"ports={sc['allowed_ports'] or 'any'}"
            + (f"  denied={sc['denied_domains'] + sc['denied_cidr_ranges']}"
               if sc["denied_domains"] or sc["denied_cidr_ranges"] else ""),
            "  target in scope  : " + ("yes" if self.target_in_scope else f"NO - {self.target_rejection}"),
            f"  effective hosts  : {', '.join(self.effective_hosts) or '-'}",
        ]
        for ph in self.phases:
            tags = ("ACTIVE" if ph.active else "passive") + (", needs approval" if ph.gated else "")
            lines.append(f"  phase {ph.phase:<18} [{tags}]")
            for c in ph.capabilities:
                kind = "active " if c.active else "passive"
                lines.append(f"    - {c.id:<20} {kind} noise={c.noise:<6} ports={c.ports}"
                             + (f"  BLOCKED: {c.blocked}" if c.blocked else ""))
        lines.append(f"  approval gates   : {', '.join(self.gates) or 'none'}")
        b = self.budget
        if self.llm_enabled:
            lines.append(f"  LLM budget       : warn ${b['warn_at_usd']:.2f}, hard stop ${b['halt_at_usd']:.2f}")
        else:
            lines.append("  LLM              : OFF - no model is called; goal text is ignored, runbook templates "
                         "and the default planner order are used")
        if self.workflow:
            wf = self.workflow
            lines.append(f"  workflow         : {wf['id']} (file sha256 {wf['sha256'][:16]}, at most {wf['max_runs']} capability runs)")
            for name, value in (wf.get("options") or {}).items():
                lines.append(f"    option {name} = {value}")
            for ag in wf.get("agents", []):
                notes = f"; notes: {', '.join(ag['knowledge'])}" if ag["knowledge"] else ""
                lines.append(f"    - MODEL AGENT {ag['id']}: {ag['objective']!r} may run {', '.join(ag['capabilities'])} "
                             f"(at most {ag['max_iterations']} replies, {ag['max_tool_calls']} runs{notes})")
            for c in wf["capabilities"]:
                kind = "active " if c["active"] else "passive"
                lines.append(f"    - {c['id']:<20} {kind} noise={c['noise']:<6} ports={c['ports']}"
                             + (f"  via {c['tool']}" if c["tool"] else "")
                             + (f"  BLOCKED: {c['blocked']}" if c["blocked"] else ""))
        if self.llm_enabled and self.context:
            cx = self.context
            how = "operator setting" if cx.get("override") else "automatic"
            lines.append(f"  context budget   : {cx['budget_tokens']:,} tokens ({how}; model {cx['model'] or '?'}, "
                         f"window {cx['window']:,} from {cx['window_source']}; allowed {cx['floor']:,} to {cx['ceiling']:,})")
        for k in self.knowledge:
            lines.append(f"  knowledge pack   : {k['name']} ({k['source']}; {k['files']} notes, about {k['tokens']:,} tokens, "
                         f"sha256 {k['sha256'][:16]})")
        for cap_id, tool in sorted(self.tool_pins.items()):
            lines.append(f"  adapter pin      : {cap_id} -> {tool}")
        if self.cookie_seeded:
            lines.append("  session cookie   : seeded for exploitation/xss_exploitation (value never shown)")
        a = self.audit
        lines.append(f"  audit ledger     : {a['ledger_path']} (privileged phases fail closed: "
                     f"{', '.join(a['fail_closed_phases'])})")
        for w in self.warnings:
            lines.append(f"  WARNING: {w}")
        lines.append("  This plan sends traffic to the target. Explicit confirmation required."
                     if self.requires_confirmation else
                     "  Passive only: no traffic is sent to the target.")
        lines.append(f"  plan digest      : {self.digest[:16]}")
        return "\n".join(lines)


def require_confirmation(plan: PreflightPlan, confirmation: "Confirmation | None") -> None:
    """Raise ConfirmationRequired unless ``plan`` needs no confirmation or ``confirmation``
    names exactly this plan."""
    if not plan.requires_confirmation:
        return
    if confirmation is None:
        raise ConfirmationRequired(
            plan, "operator confirmation of the plan is required before active probes start")
    if confirmation.plan_digest != plan.digest:
        raise ConfirmationRequired(
            plan, "the confirmed plan no longer matches the plan that would run; review and confirm again")


def _digest(plan: PreflightPlan) -> str:
    body = plan.to_dict()
    body["digest"] = ""
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()


def _effective_ports(cap, allowed: list[int], enforce: bool) -> tuple[str, str]:
    """(human readable ports, blocked reason). Mirrors PolicyEngine's port rules."""
    if not enforce or not allowed:
        if cap.id == "port_scan":
            return "tool default / goal hints", ""
        return (str(cap.default_port) if cap.default_port else "n/a"), ""
    if cap.id == "port_scan":
        return ",".join(str(p) for p in sorted(allowed)), ""
    if cap.default_port is None:
        return "n/a", ""
    if cap.default_port in allowed:
        return str(cap.default_port) + (f" (of allowed {sorted(allowed)})" if len(allowed) > 1 else ""), ""
    return str(cap.default_port), (
        f"default port {cap.default_port} is not in allowed_ports {sorted(allowed)}"
        " unless the planner picks an allowed port")


def phase_capabilities(runbook, target: str) -> dict:
    """phase -> capabilities the runbook can run against this target, in kill-chain order.

    A phase with no capability for the target type (recon on an IP, for example) is left
    out. The plan and the TUI's kill chain both use this, so they show the same stages."""
    allowed_for_target = TARGET_CAPABILITY_MAP.get(detect_target_type(target), [])
    opsec_idx = OPSEC_LEVELS.index(runbook.opsec_level)
    out: dict = {}
    for phase in runbook.phases:
        caps = [cap for cap in CAPABILITY_REGISTRY.values()
                if cap.phase == phase and cap.id not in runbook.excluded_capabilities
                and cap.id in allowed_for_target and OPSEC_LEVELS.index(cap.opsec_min) <= opsec_idx]
        if caps:
            out[phase] = caps
    return out


def planned_stages(runbook, target: str) -> tuple[list[str], list[str]]:
    """(phases, gated phases) this runbook will actually have against ``target``: the same
    stages and gates the preflight plan shows."""
    phases = list(phase_capabilities(runbook, target))
    gated = set(GATED_PHASES) | set(runbook.gates or [])
    return phases, [p for p in phases if p in gated]


def build_preflight(*, target: str, scope_definition, runbook, settings=None,
                    enforce_ports: bool = True, workflow=None,
                    tool_pins: dict[str, str] | None = None, cookie_seeded: bool = False) -> PreflightPlan:
    """Describe what ``runbook`` will do against ``target`` within ``scope_definition``."""
    target_type = detect_target_type(target)
    ttype = getattr(target_type, "value", str(target_type))
    gate = ScopeGate(scope_definition, enforce_ports=enforce_ports)
    rejection = gate.rejection_reason(target)
    gated = set(GATED_PHASES) | set(runbook.gates or [])
    allowed_ports = sorted(scope_definition.allowed_ports or [])

    phases: list[PhasePlan] = []
    for phase, caps in phase_capabilities(runbook, target).items():
        plan = PhasePlan(phase=phase, gated=phase in gated, active=False)
        for cap in caps:
            ports, blocked = _effective_ports(cap, allowed_ports, enforce_ports)
            plan.capabilities.append(CapabilityPlan(
                id=cap.id, name=cap.name, phase=phase, active=cap.opsec_min != "SILENT",
                noise=cap.noise_level, gated=phase in gated, ports=ports, blocked=blocked))
        plan.active = any(c.active for c in plan.capabilities)
        phases.append(plan)

    hosts: list[str] = []
    try:
        net = ipaddress.ip_network(target, strict=False)
        hosts.append(f"{net} ({net.num_addresses} addresses)")
    except ValueError:
        try:
            from redops.core.execution_engine import ExecutionEngine
            hosts.append(ExecutionEngine._exec_target(target))
        except Exception:  # pragma: no cover - defensive
            hosts.append(target)

    warnings: list[str] = []
    if rejection:
        warnings.append(f"target is outside the authorized scope ({rejection}); every task will be refused")
    if not scope_definition.allowed_ports:
        warnings.append("allowed_ports is empty: no port restriction is applied")
    if not phases:
        warnings.append("this runbook has no capabilities for the target type")
    for c in (c for p in phases for c in p.capabilities if c.blocked):
        warnings.append(f"{c.id}: {c.blocked}")

    wf_plan: dict = {}
    if workflow is not None:
        from redops.workflows.model import Agent, Step, walk
        seen: set[tuple[str, str]] = set()
        wf_caps: list[dict] = []
        wf_agents: list[dict] = []
        wanted: list[tuple[str, str]] = []
        for node in walk(workflow.steps):
            if isinstance(node, Agent):
                wf_agents.append({"id": node.id, "objective": node.objective, "capabilities": node.capabilities,
                                  "knowledge": node.knowledge, "max_iterations": node.max_iterations,
                                  "max_tool_calls": node.max_tool_calls})
                wanted += [(c, "") for c in node.capabilities]
            elif isinstance(node, Step):
                wanted.append((node.capability, node.tool))
        for cap_id, tool in wanted:
            if (cap_id, tool) in seen:
                continue
            seen.add((cap_id, tool))
            node = SimpleNamespace(capability=cap_id, tool=tool)
            cap = CAPABILITY_REGISTRY[node.capability]
            ports, blocked = _effective_ports(cap, allowed_ports, enforce_ports)
            wf_caps.append({"id": cap.id, "name": cap.name, "phase": cap.phase, "active": cap.opsec_min != "SILENT",
                            "noise": cap.noise_level, "gated": cap.phase in gated, "ports": ports,
                            "blocked": blocked, "tool": node.tool})
        wf_plan = {"id": workflow.id, "name": workflow.name, "source": workflow.source, "sha256": workflow.sha256,
                   "max_runs": workflow.max_runs, "capabilities": wf_caps, "agents": wf_agents,
                   "options": dict(workflow.values)}
        if wf_agents and not bool(getattr(settings, "llm_enabled", True)):
            warnings.append(f"workflow {workflow.id}: {len(wf_agents)} agent step(s) need a model and will be skipped "
                            "because the LLM is off")
        for wc in wf_caps:
            if wc["blocked"]:
                warnings.append(f"workflow {workflow.id}: {wc['id']}: {wc['blocked']}")

    budget = {"warn_at_usd": 3.0, "halt_at_usd": 5.0}
    ledger_path = "operator.log.jsonl"
    if settings is not None:
        from redops.core.budget import BudgetService
        pol = BudgetService.policy_from_settings(settings)
        budget = {"warn_at_usd": pol.warn_at_usd, "halt_at_usd": pol.halt_at_usd}
        ledger_path = str(getattr(settings, "operator_log_path", ledger_path))

    context: dict = {}
    if settings is not None and bool(getattr(settings, "llm_enabled", True)):
        from redops.llm.model_profile import clamp_budget, context_limits
        limits = context_limits(settings)
        chosen = getattr(settings, "context_budget_tokens", None)
        chosen = chosen if isinstance(chosen, int) and not isinstance(chosen, bool) and chosen > 0 else None
        context = {**limits.to_dict(), "override": chosen,
                   "budget_tokens": clamp_budget(chosen, limits) if chosen else limits.default}

    knowledge: list[dict] = []
    if settings is not None and bool(getattr(settings, "llm_enabled", True)):
        from redops.knowledge.packs import KnowledgeError, selected
        try:
            knowledge = [p.summary() for p in selected(settings)]
        except KnowledgeError as exc:
            warnings.append(f"{exc}; the model will not be given it")

    result = PreflightPlan(
        target=target, target_type=ttype, runbook_id=runbook.id, runbook_name=runbook.name,
        opsec_level=runbook.opsec_level,
        scope={"domains": list(scope_definition.domains), "cidr_ranges": list(scope_definition.cidr_ranges),
               "allowed_ports": allowed_ports, "denied_domains": list(scope_definition.denied_domains),
               "denied_cidr_ranges": list(scope_definition.denied_cidr_ranges),
               "enforce_ports": enforce_ports},
        target_in_scope=rejection is None, target_rejection=rejection or "",
        effective_hosts=hosts, phases=phases, gates=sorted(g for g in gated if any(p.phase == g for p in phases)),
        requires_confirmation=any(p.active for p in phases) or any(wc["active"] for wc in wf_plan.get("capabilities", [])),
        budget=budget,
        audit={"ledger_path": ledger_path, "fail_closed_phases": sorted(GATED_PHASES | set(runbook.gates or []))},
        warnings=warnings,
        llm_enabled=bool(getattr(settings, "llm_enabled", True)),
        context=context,
        workflow=wf_plan,
        knowledge=knowledge,
        tool_pins=dict(tool_pins or {}),
        cookie_seeded=bool(cookie_seeded),
    )
    result.digest = _digest(result)
    return result
