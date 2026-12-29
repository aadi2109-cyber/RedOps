"""Per-finding investigation: fixed playbooks, not a free-form LLM loop.

A playbook is an ordered list of steps. Each step runs one capability against
the finding. Read-only steps run automatically; exploit steps are returned as
pending approvals instead of running (per-step operator gate).

Tool execution is injected as `run_step`, so the investigator is testable
without network access and the orchestrator decides how steps are executed.
"""
from __future__ import annotations

import inspect
from urllib.parse import urlsplit
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

# Step kinds. Only "read" runs without operator approval.
READ = "read"
EXPLOIT = "exploit"

DEFAULT_MAX_DEPTH = 2
DEFAULT_MAX_STEPS = 12


@dataclass(frozen=True)
class Step:
    name: str
    capability: str
    kind: str
    options: dict = field(default_factory=dict)


@dataclass
class StepResult:
    ok: bool
    evidence: dict = field(default_factory=dict)
    child_findings: list[dict] = field(default_factory=list)


@dataclass
class InvestigationResult:
    finding_id: str
    playbook: str | None
    new_status: str = "observed"
    steps_run: list[str] = field(default_factory=list)
    pending_approvals: list[Step] = field(default_factory=list)
    evidence: dict = field(default_factory=dict)
    children: list["InvestigationResult"] = field(default_factory=list)


def classify(finding: dict) -> str | None:
    """Map a finding to a playbook name, or None when no playbook applies."""
    ftype = str(finding.get("type", ""))
    title = str(finding.get("title", "")).lower()
    if ftype in ("web_form", "web_param"):
        return "sqli_param"
    if ftype in ("web_path", "vulnerability") and "sensitive path" in title:
        return "exposed_path"
    if ftype == "vulnerability" and ("auth" in title or "login" in title):
        return "missing_auth"
    return None


def _target(finding: dict) -> str:
    return str(finding.get("value") or finding.get("target") or finding.get("path") or "")


def _port_path(url: str) -> tuple[int, str]:
    """The (port, path) a URL names, so playbook steps can use the keys adapters read."""
    try:
        parts = urlsplit(url if "://" in url else f"//{url}")
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return 80, "/"
    return port, parts.path or "/"


def playbook_steps(name: str, finding: dict) -> list[Step]:
    url = _target(finding)
    params = (finding.get("evidence") or {}).get("params") or []
    port, path = _port_path(url)
    # Options use the keys each adapter reads and the task contract allows, so every
    # step builds a valid task. Targets come from the scoped finding, never the model.
    if name == "exposed_path":
        # Confirm the path still serves content; no write, no exploit.
        return [Step("reverify_path", "web_path_discovery", READ, {"ports": [port]})]
    if name == "sqli_param":
        # Find which parameter is injectable: detection is an exploit-class action.
        return [
            Step("reverify_form", "web_param_discovery", READ, {"urls": [url]}),
            Step("detect_sqli", "exploitation", EXPLOIT, {"port": port, "path": path}),
        ]
    if name == "missing_auth":
        return [
            Step("reverify_auth", "web_vuln_scan", READ,
                 {"ports": [port], "targets": [{"url": url, "params": list(params), "method": "GET"}]}),
            Step("probe_auth", "exploitation", EXPLOIT, {"port": port, "path": path}),
        ]
    return []


async def investigate(
    finding: dict,
    run_step: Callable[[Step], StepResult | Awaitable[StepResult]],
    *,
    depth: int = 0,
    max_depth: int = DEFAULT_MAX_DEPTH,
    budget: list[int] | None = None,
    approved: Callable[[Step], bool] = lambda s: False,
) -> InvestigationResult:
    """Run the playbook for one finding.

    `run_step` may be sync or async (the CyberAgent runner is async). `budget`
    is a single-element list holding remaining steps across the whole tree, so
    child investigations share one cap. Exploit steps run only when
    `approved(step)` is True; otherwise they are returned in pending_approvals.
    """
    fid = str(finding.get("finding_id", ""))
    budget = budget if budget is not None else [DEFAULT_MAX_STEPS]
    name = classify(finding)
    result = InvestigationResult(finding_id=fid, playbook=name)
    if name is None:
        return result

    for step in playbook_steps(name, finding):
        if budget[0] <= 0:
            break
        if step.kind == EXPLOIT and not approved(step):
            result.pending_approvals.append(step)
            continue
        budget[0] -= 1
        outcome: Any = run_step(step)
        if inspect.isawaitable(outcome):
            outcome = await outcome
        result.steps_run.append(step.name)
        result.evidence.update(outcome.evidence)
        if not outcome.ok:
            result.new_status = "blocked"
            return result
        result.new_status = "verified"

        if depth < max_depth:
            for child in outcome.child_findings:
                result.children.append(
                    await investigate(child, run_step, depth=depth + 1, max_depth=max_depth,
                                      budget=budget, approved=approved)
                )
    return result
