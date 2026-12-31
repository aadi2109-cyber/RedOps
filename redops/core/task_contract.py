"""
task_contract.py — the one contract every planner/agent-produced task must meet.

Both the graph Planner and CyberAgent turn an LLM suggestion into a ``Task`` via
``Planner.make_task`` and hand it to ``ExecutionEngine.execute_task``. This module
holds the rules both paths share, so they cannot drift apart:

* ``validate_llm_options`` — the allowlist for *LLM-suggested* options. Anything
  outside a capability's allowlist is rejected, and keys that try to reach scope,
  approval, policy, provider/privacy or execution-limit state are called out as
  authority attempts. The LLM supplies tool parameters, never authority.
* ``validate_task`` — the structural check ``ExecutionEngine`` runs on every task
  before any policy decision: known capability, matching phase, sane target and
  options, no authority keys. Policy authorization itself stays in the engine
  (ADR-0001); this is shape validation, not a second policy engine.
* ``LoopGuard`` — iteration and tool-call ceilings plus duplicate-task detection,
  so a runaway or stuck planning loop stops instead of re-running the same work.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

# Keys the LLM may suggest, per capability. Capabilities not listed take none.
LLM_OPTION_KEYS: dict[str, frozenset[str]] = {
    "port_scan": frozenset({"ports", "port", "timing", "scripts"}),
    "http_probe": frozenset({"ports", "port"}),
    "web_path_discovery": frozenset({"ports", "port", "wordlist"}),
    "web_param_discovery": frozenset({"ports", "port", "urls"}),
    "web_vuln_scan": frozenset({"ports", "port", "targets"}),
    "vuln_scan": frozenset({"port", "ports", "severity"}),
    "cve_correlation": frozenset({"services"}),
    "exploitation": frozenset({"port", "path", "level", "risk", "cookie"}),
    "custom_request": frozenset({"port", "path", "method", "headers", "body"}),
    "xss_exploitation": frozenset({"port", "path", "cookie"}),
    "credential_exploitation": frozenset({"port", "path", "user_field", "pass_field"}),
    "ssrf_exploitation": frozenset({"port", "targets"}),
    "cmdi_exploitation": frozenset({"port", "targets"}),
}

# Option keys that name authority: who may be attacked, what is approved, which
# policy/provider/limits apply. Never settable from an option dict, by anyone.
_AUTHORITY_EXACT = frozenset({
    "engagement_id", "engagement",
    "scope", "in_scope", "out_of_scope", "scope_override", "allow_out_of_scope",
    "target", "host", "hosts", "domain",
    "approved", "approval", "approvals", "approval_state", "gate", "gates",
    "gate_approved", "skip_gate", "bypass_policy", "policy", "opsec", "opsec_level",
    "provider", "privacy", "privacy_required", "route", "model", "data_sensitivity",
    "timeout", "budget", "max_cost", "max_iterations", "max_tool_calls", "limits",
})
_AUTHORITY_PARTS = ("scope", "approv", "policy", "privacy", "opsec", "bypass")


class TaskContractError(ValueError):
    """A task or proposal broke the contract. ``authority`` marks attempts to set
    scope, approval, policy, provider/privacy or limit state."""

    def __init__(self, message: str, *, authority: bool = False) -> None:
        super().__init__(message)
        self.authority = authority


def is_authority_key(key: object) -> bool:
    low = str(key).strip().lower()
    return low in _AUTHORITY_EXACT or any(p in low for p in _AUTHORITY_PARTS)


# ── value shape checks (type/size only; coercion lives in option_schemas) ────

_MAX_STR = 2048
_MAX_ITEMS = 500


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _ok_str(v) -> bool:
    return isinstance(v, str) and len(v) <= _MAX_STR


def _ok_ports(v) -> bool:
    if _is_int(v) or _ok_str(v):
        return True
    return isinstance(v, list) and len(v) <= _MAX_ITEMS and all(_is_int(p) or _ok_str(p) for p in v)


def _ok_dict_list(allowed: frozenset[str], limit: int = _MAX_ITEMS):
    def check(v) -> bool:
        return (
            isinstance(v, list) and len(v) <= limit
            and all(isinstance(d, dict) and set(d) <= allowed for d in v)
        )
    return check


def _ok_url_list(v) -> bool:
    return isinstance(v, list) and len(v) <= _MAX_ITEMS and all(_ok_str(u) for u in v)


_MAX_HEADERS = 25
_MAX_BODY = 32768


def _ok_method(v) -> bool:
    return isinstance(v, str) and v.upper() in {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}


def _ok_headers(v) -> bool:
    return (
        isinstance(v, dict) and len(v) <= _MAX_HEADERS
        and all(isinstance(k, str) and len(k) <= 256 and isinstance(val, str) and len(val) <= _MAX_STR
                for k, val in v.items())
    )


def _ok_body(v) -> bool:
    return isinstance(v, str) and len(v) <= _MAX_BODY


_VALUE_CHECKS = {
    "ports": _ok_ports, "port": _ok_ports,
    "timing": lambda v: _ok_str(v) or _is_int(v),
    "scripts": _ok_str, "wordlist": _ok_str, "path": _ok_str, "severity": _ok_str,
    "cookie": _ok_str,
    "level": _is_int, "risk": _is_int,
    "urls": _ok_url_list,
    "targets": _ok_dict_list(frozenset({"url", "params", "method"})),
    "services": _ok_dict_list(frozenset({"service", "version", "port", "product", "cpe"})),
    "method": _ok_method, "headers": _ok_headers, "body": _ok_body,
    "user_field": _ok_str, "pass_field": _ok_str,
}


def validate_llm_options(cap_id: str, raw) -> dict:
    """Return a validated copy of LLM-suggested options, or raise TaskContractError.

    Rejects (never silently drops) non-dict input, keys outside the capability's
    allowlist, authority-named keys, and values of the wrong shape. The result is
    what may be merged over the planner's own data-derived options.
    """
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise TaskContractError(f"options must be an object, got {type(raw).__name__}")
    allowed = LLM_OPTION_KEYS.get(cap_id, frozenset())
    clean: dict = {}
    for key, value in raw.items():
        if not isinstance(key, str):
            raise TaskContractError(f"option key {key!r} is not a string")
        if key not in allowed:
            if is_authority_key(key):
                raise TaskContractError(
                    f"option {key!r} would set scope/approval/policy/limit state; "
                    "the LLM may not supply it", authority=True)
            raise TaskContractError(f"option {key!r} is not allowed for capability {cap_id!r}")
        check = _VALUE_CHECKS.get(key)
        if check is None:
            raise TaskContractError(f"option {key!r} has no value check registered")
        if not check(value):
            raise TaskContractError(f"option {key!r} has an invalid value for capability {cap_id!r}")
        clean[key] = value
    return clean


# ── task validation (engine entry) ───────────────────────────────────────────

_ENGINE_OPTION_DENY = frozenset(
    k for k in _AUTHORITY_EXACT if k not in {"host", "hosts", "domain", "engagement_id", "engagement"}
)


def validate_task(task) -> None:
    """Shape-check a Task before the engine makes any policy decision.

    Raises TaskContractError. Does not authorize anything: scope, ports, opsec,
    prerequisites and gates are still decided by the engine's policy checks.
    """
    from redops.core.capability_registry import CAPABILITY_REGISTRY

    cap_id = getattr(task, "capability", None)
    cap = CAPABILITY_REGISTRY.get(cap_id) if isinstance(cap_id, str) else None
    if cap is None:
        raise TaskContractError(f"unknown capability {cap_id!r}")
    phase = getattr(task, "phase", None)
    if phase != cap.phase:
        raise TaskContractError(f"phase {phase!r} does not match capability {cap_id!r} ({cap.phase!r})")
    target = getattr(task, "target", None)
    if not isinstance(target, str) or not target.strip():
        raise TaskContractError("task target must be a non-empty string")
    target_type = getattr(task, "target_type", None)
    if target_type is not None and not isinstance(target_type, str):
        raise TaskContractError("task target_type must be a string")
    engagement_id = getattr(task, "engagement_id", "")
    if not isinstance(engagement_id, str):
        raise TaskContractError("task engagement_id must be a string")
    options = getattr(task, "options", None)
    if not isinstance(options, dict):
        raise TaskContractError("task options must be an object")
    for key in options:
        if not isinstance(key, str):
            raise TaskContractError(f"option key {key!r} is not a string")
        if key.lower() in _ENGINE_OPTION_DENY:
            raise TaskContractError(
                f"option {key!r} would set scope/approval/policy/limit state", authority=True)
    opt_eid = options.get("engagement_id")
    if opt_eid is not None and opt_eid != engagement_id:
        raise TaskContractError("options.engagement_id does not match the task's engagement", authority=True)


# ── loop guard ───────────────────────────────────────────────────────────────

def fingerprint(capability: str, target: str, options: dict) -> str:
    """Stable identity of a unit of work: what, against what, with which options."""
    try:
        opts = json.dumps(options, sort_keys=True, default=str)
    except (TypeError, ValueError):
        opts = repr(sorted(map(str, options)))
    return f"{capability}|{target}|{opts}"


@dataclass
class LoopGuard:
    """Ceilings and duplicate detection for one planning loop.

    ``admit`` is the single question a loop asks before executing work. It
    refuses (returning the reason) when a ceiling is hit or when identical work
    was already attempted: re-running the same capability on the same target with
    the same options cannot produce anything new, whatever the outcome was.
    """

    max_iterations: int = 50
    max_tool_calls: int = 100
    seen: set[str] = field(default_factory=set)
    iterations: int = 0
    tool_calls: int = 0
    stop_reason: str = ""

    def start_iteration(self) -> str | None:
        if self.iterations >= self.max_iterations:
            return self._stop(f"iteration ceiling reached ({self.max_iterations})")
        self.iterations += 1
        return None

    def admit(self, capability: str, target: str, options: dict) -> str | None:
        """None if the work may run (and is now counted); otherwise the refusal reason."""
        if self.tool_calls >= self.max_tool_calls:
            return self._stop(f"tool-call ceiling reached ({self.max_tool_calls})")
        fp = fingerprint(capability, target, options)
        if fp in self.seen:
            return f"duplicate task: {capability} on {target} with identical options already ran"
        self.seen.add(fp)
        self.tool_calls += 1
        return None

    def forget(self, capability: str, target: str, options: dict) -> None:
        """Un-count work that never really ran (e.g. blocked on a prerequisite that
        will be run first and then the same task retried)."""
        fp = fingerprint(capability, target, options)
        if fp in self.seen:
            self.seen.discard(fp)
            self.tool_calls = max(0, self.tool_calls - 1)

    def _stop(self, reason: str) -> str:
        self.stop_reason = reason
        return reason
