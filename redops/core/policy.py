"""
policy.py — the single Policy Enforcement Point for tool execution.

Every task, whether authored by the Planner (graph-walk path) or the
CyberAgent (LLM tool-calling path), funnels through ExecutionEngine.execute_task,
which consults PolicyEngine.evaluate() before any subprocess is spawned. This is
the one place where scope, opsec, capability prerequisites, and operator gates are
enforced — the Planner's pre-filtering is advisory; this is authoritative.

Design principle: the LLM proposes, deterministic policy disposes. Nothing an LLM
emits (chosen capability, suggested options) is trusted to satisfy a safety check.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

from redops.core.capability_registry import CAPABILITY_REGISTRY, get_capability
from redops.core.opsec import OPSEC_LEVELS
from redops.core.option_schemas import sanitize_options
from redops.core.scope_gate import effective_port

# Phases that ALWAYS require explicit operator approval, regardless of runbook.
# The runbook's own `gates` list is added on top of these at evaluation time.
# Gating MORE is the safe direction; extend this set rather than trimming it.
GATED_PHASES: frozenset[str] = frozenset({"exploitation", "post_exploitation"})

# All phases that exist in the capability graph — used to filter junk out of
# operator-approval payloads so GateKeeper only records real phases.
_KNOWN_PHASES: frozenset[str] = frozenset(c.phase for c in CAPABILITY_REGISTRY.values())


@dataclass
class PolicyDecision:
    allowed: bool
    code: str      # ok|scope_blocked|opsec_blocked|prereq_blocked|gate_required
    reason: str = ""
    notes: list[str] = field(default_factory=list)  # option coercions applied


@dataclass(frozen=True)
class ApprovalRecord:
    """One operator decision on a gate, tied to the engagement and the tasks waiting on it."""
    engagement_id: str
    phase: str
    decision: str            # "approved" | "declined"
    actor: str
    timestamp: str
    task_ids: tuple[str, ...] = ()
    capabilities: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {"engagement_id": self.engagement_id, "phase": self.phase,
                "decision": self.decision, "actor": self.actor, "timestamp": self.timestamp,
                "task_ids": list(self.task_ids), "capabilities": list(self.capabilities)}


class GateKeeper:
    """
    Tracks operator gate approvals per (engagement_id, phase). Subscribes to
    OPERATOR_APPROVED so approvals granted via the CLI un-gate future tasks.

    An approval only ever un-gates the specific gated phase it names — approving
    an exploitation gate must NOT implicitly approve post_exploitation.

    Every approve/decline is also kept as an ``ApprovalRecord`` naming the engagement,
    the gated phase and the tasks that were waiting on it (learned from GATE_REQUIRED).
    """

    def __init__(self, event_bus=None) -> None:
        self._approved: set[tuple[str, str]] = set()
        self._waiting: dict[tuple[str, str], dict[str, str]] = {}   # (eng, phase) -> {task_id: capability}
        self._records: list[ApprovalRecord] = []
        if event_bus is not None:
            from redops.core.events import GATE_REQUIRED, OPERATOR_APPROVED, OPERATOR_DECLINED
            event_bus.subscribe(GATE_REQUIRED, self.on_gate_required)
            event_bus.subscribe(OPERATOR_APPROVED, self.on_operator_approved)
            event_bus.subscribe(OPERATOR_DECLINED, self.on_operator_declined)

    def approve(self, engagement_id: str, phase: str) -> None:
        if phase:
            self._approved.add((engagement_id, phase))

    def is_approved(self, engagement_id: str, phase: str) -> bool:
        return (engagement_id, phase) in self._approved

    def waiting_on(self, engagement_id: str, phase: str) -> dict[str, str]:
        """task_id -> capability for tasks currently blocked on this gate."""
        return dict(self._waiting.get((engagement_id, phase), {}))

    def approvals(self, engagement_id: str | None = None) -> list[ApprovalRecord]:
        return [r for r in self._records if engagement_id in (None, r.engagement_id)]

    def on_gate_required(self, event) -> None:
        payload = getattr(event, "payload", {}) or {}
        phase = payload.get("phase") or ""
        task_id = payload.get("task_id")
        if phase and task_id:
            self._waiting.setdefault((event.engagement_id, phase), {})[str(task_id)] = str(
                payload.get("capability", ""))

    def _record(self, event, decision: str, phase: str) -> None:
        payload = getattr(event, "payload", {}) or {}
        waiting = self._waiting.get((event.engagement_id, phase), {})
        self._records.append(ApprovalRecord(
            engagement_id=event.engagement_id, phase=phase, decision=decision,
            actor=str(payload.get("actor", "operator")),
            timestamp=datetime.now(timezone.utc).isoformat(),
            task_ids=tuple(waiting), capabilities=tuple(sorted(set(waiting.values()))),
        ))

    def on_operator_approved(self, event) -> None:
        payload = getattr(event, "payload", {}) or {}
        target_phase = self._resolve_phase(payload)
        if target_phase:
            self._approved.add((event.engagement_id, target_phase))
            self._record(event, "approved", target_phase)

    def on_operator_declined(self, event) -> None:
        payload = getattr(event, "payload", {}) or {}
        phase = self._resolve_phase(payload) or str(payload.get("phase", ""))
        if phase:
            self._record(event, "declined", phase)

    @staticmethod
    def _resolve_phase(payload: dict) -> str | None:
        # Prefer the exact capability phase if the approval names a capability.
        cap = payload.get("capability")
        if cap:
            try:
                return get_capability(cap).phase
            except KeyError:
                pass
        # Otherwise accept the phase string only if it's a real graph phase
        # (the engine surfaces the canonical phase in GATE_REQUIRED).
        phase_raw = str(payload.get("phase", "")).strip().lower()
        if phase_raw in _KNOWN_PHASES:
            return phase_raw
        for gp in GATED_PHASES:
            if gp in phase_raw:
                return gp
        return None


class PolicyEngine:
    """
    Evaluates a task against scope (ports), opsec ceiling, capability
    prerequisites, and operator gates. Port enforcement mutates task.options in
    place so the adapter only ever receives in-scope ports.
    """

    def __init__(self, scope_gate=None, runbook=None, memory_manager=None, gatekeeper=None) -> None:
        self._scope_gate = scope_gate
        self._runbook = runbook
        self._memory = memory_manager
        self._gatekeeper = gatekeeper

    def evaluate(self, task, engagement_id: str) -> PolicyDecision:
        cap_id = getattr(task, "capability", "")
        try:
            cap = get_capability(cap_id)
        except KeyError:
            # Unknown capability: nothing we can reason about deterministically.
            # Scope host check (in the engine) still applies; let it through here.
            return PolicyDecision(True, "ok")

        # Sanitize LLM-authored options BEFORE any check — this is the argument-
        # injection / tool-abuse boundary (nmap --script, ffuf -w, sqlmap path...).
        # Runs on every task; notes ride along for the audit log.
        level = getattr(self._runbook, "opsec_level", "NORMAL") or "NORMAL"
        notes = sanitize_options(cap_id, getattr(task, "options", None), level)

        excluded = getattr(self._runbook, "excluded_capabilities", None) or []
        if cap_id in excluded:
            return PolicyDecision(
                False, "runbook_excluded",
                f"{cap_id} is excluded by runbook {getattr(self._runbook, 'id', '?')}",
                notes,
            )

        # A capability whose phase isn't in the runbook's declared phases is out
        # of scope for this runbook — enforced here so the CyberAgent path can't
        # reach it either (e.g. web-surface must never run an exploitation cap).
        phases = getattr(self._runbook, "phases", None)
        if phases and cap.phase not in phases:
            return PolicyDecision(
                False, "phase_excluded",
                f"{cap_id} phase={cap.phase} not in runbook phases {list(phases)}",
                notes,
            )

        ok, reason = self._enforce_ports(task, cap_id)
        if not ok:
            return PolicyDecision(False, "scope_blocked", reason, notes)

        ok, reason = self._check_opsec(cap)
        if not ok:
            return PolicyDecision(False, "opsec_blocked", reason, notes)

        ok, reason = self._check_prereqs(cap, engagement_id)
        if not ok:
            return PolicyDecision(False, "prereq_blocked", reason, notes)

        # A capability is gated if its phase is globally gated OR the runbook
        # names its phase in `gates` (e.g. web-surface gates vuln_analysis).
        gated = GATED_PHASES | set(getattr(self._runbook, "gates", None) or [])
        if cap.phase in gated:
            approved = self._gatekeeper and self._gatekeeper.is_approved(engagement_id, cap.phase)
            if not approved:
                return PolicyDecision(
                    False, "gate_required",
                    f"Capability {cap_id} (phase={cap.phase}) requires operator approval",
                    notes,
                )

        return PolicyDecision(True, "ok", notes=notes)

    # ── individual checks ────────────────────────────────────────────────────

    def _enforce_ports(self, task, cap_id: str) -> tuple[bool, str]:
        """Constrain the ports a task will touch to the scope allowlist.

        Mutates task.options in place. Returns (ok, reason); ok=False means no
        in-scope ports remain and the task must not run.
        """
        allowed = set(getattr(getattr(self._scope_gate, "scope", None), "allowed_ports", []) or [])
        enforce = getattr(self._scope_gate, "enforce_ports", True)
        if not enforce or not allowed:
            return True, ""  # empty allowlist == no port restriction (existing semantics)

        opts = getattr(task, "options", None)
        if not isinstance(opts, dict):
            return True, ""

        if cap_id == "port_scan":
            requested = self._parse_port_spec(opts.get("ports"))
            final = sorted(allowed) if requested is None else sorted(requested & allowed)
            # Requested ports are all out of scope: scan the in-scope ports instead
            # of rejecting. Only in-scope ports are ever touched either way.
            if not final:
                final = sorted(allowed)
            opts["ports"] = ",".join(str(p) for p in final)
            return True, ""

        ports = opts.get("ports")
        if isinstance(ports, str):
            # "80,443" — adapters iterate this, so a string would be read per character.
            parsed = [self._as_int(p) for p in ports.split(",") if p.strip()]
            if any(p < 0 for p in parsed):
                return False, f"{cap_id}: malformed ports {ports!r}"
            ports = opts["ports"] = parsed
        if isinstance(ports, (list, tuple)) and ports:
            filtered = [int(p) for p in ports if self._as_int(p) in allowed]
            opts["ports"] = filtered
            if not filtered:
                return False, f"{cap_id}: no in-scope ports (allowed={sorted(allowed)})"
            return True, ""
        if ports is not None and not ports:
            opts.pop("ports")  # empty list == "not specified"; adapters fall back to `port`

        if opts.get("port") is not None:
            if self._as_int(opts["port"]) not in allowed:
                return False, f"{cap_id}: port {opts['port']} out of scope (allowed={sorted(allowed)})"
            return True, ""

        # No port named. Resolve the port the adapter would actually use and
        # authorize THAT, writing it into the options so the adapter can't pick
        # a different default after this check.
        effective = self._effective_default_port(task, cap_id)
        if effective is None:
            return True, ""
        if effective < 0:
            return False, f"{cap_id}: target {getattr(task, 'target', '')!r} has a malformed port"
        if effective not in allowed:
            return False, (
                f"{cap_id}: effective port {effective} out of scope (allowed={sorted(allowed)})"
            )
        opts["port"] = effective
        return True, ""

    @staticmethod
    def _effective_default_port(task, cap_id: str) -> int | None:
        """Port a task with no port option will hit: the URL target's (explicit or
        scheme default), else the capability's declared default. -1 = malformed."""
        target = getattr(task, "target", "") or ""
        if isinstance(target, str) and "://" in target:
            parts = urlsplit(target)
            try:
                port = effective_port(parts.scheme, parts.port)
            except ValueError:
                return -1
            if port is not None:
                return port
        try:
            return get_capability(cap_id).default_port
        except KeyError:
            return None

    def _check_opsec(self, cap) -> tuple[bool, str]:
        level = getattr(self._runbook, "opsec_level", "NORMAL") or "NORMAL"
        try:
            current_idx = OPSEC_LEVELS.index(level)
            required_idx = OPSEC_LEVELS.index(cap.opsec_min)
        except ValueError:
            return True, ""
        if required_idx > current_idx:
            return False, (
                f"{cap.id} needs opsec>={cap.opsec_min} but engagement is at {level}"
            )
        return True, ""

    def _check_prereqs(self, cap, engagement_id: str) -> tuple[bool, str]:
        if self._memory is None:
            return True, ""  # cannot evaluate without memory; skip rather than false-block
        completed = set(self._memory.get_completed_capabilities(engagement_id))
        missing = [r for r in cap.requires if r not in completed]
        if missing:
            return False, f"{cap.id} requires {missing} which have not completed"
        return True, ""

    # ── helpers ──────────────────────────────────────────────────────────────

    @staticmethod
    def _as_int(value) -> int:
        try:
            return int(value)
        except (ValueError, TypeError):
            return -1

    @staticmethod
    def _parse_port_spec(spec) -> set[int] | None:
        """Return a discrete port set, or None meaning 'all/broad' (ranges, '-')."""
        if spec is None:
            return None
        if isinstance(spec, (list, tuple, set)):
            out = set()
            for p in spec:
                try:
                    out.add(int(p))
                except (ValueError, TypeError):
                    continue
            return out or None
        s = str(spec).strip()
        if s in ("", "-"):
            return None
        if "-" in s or "/" in s:  # range/CIDR-like → treat as broad, defer to allowlist
            return None
        out = set()
        for part in s.split(","):
            part = part.strip()
            if part.isdigit():
                out.add(int(part))
        return out or None
