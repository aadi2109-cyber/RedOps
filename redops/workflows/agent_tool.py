"""
agent_tool.py — how the model uses workflows.

The model may reply ``{"workflow": "<id>"}`` to run an installed workflow in one action, and (only when the
operator has switched it on) ``{"propose_workflow": "<yaml>"}`` to suggest a new one. A proposal is validated and
saved for the operator; nothing from it runs until the operator approves it with ``redops workflow approve``.

Workflow steps run through ``WorkflowRunner`` and so through ``TaskExecutor`` and the engine, with the agent's own
LoopGuard: scope, OPSEC, gates and the audit ledger apply to every step. The runner needs no model.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Callable

from redops.core.task_contract import LoopGuard
from redops.kernel.facts import sanitize_untrusted
from redops.workflows import registry as wf_registry
from redops.workflows.describe import describe  # noqa: F401  (re-exported for callers that show an outline)
from redops.workflows.findings import StoreFindings
from redops.workflows.loader import WorkflowError
from redops.workflows.model import Step, walk
from redops.workflows.options import OptionError, bind, describe_param
from redops.workflows.runner import WorkflowResult, WorkflowRunner

logger = logging.getLogger(__name__)

MAX_PROPOSALS_PER_ENGAGEMENT = 3
_MAX_FEEDBACK_LINES = 25
_MAX_FEEDBACK_CHARS = 2000

_FORMAT_HELP = """\
To suggest a new workflow reply {{"propose_workflow": "<the YAML as one string>"}}. It is only saved for the operator
to review; it cannot run until they approve it. Format:
  id: lowercase-name
  info: {{name: ..., description: ...}}
  steps:
    - id: scan                      # capability: one of the tool names above
      capability: port_scan
      with: {{ports: [80, 443]}}      # only the option keys listed for that tool
      when: "any(type='open_port')"  # optional; then: / on_failure: / else: hold more steps
    - foreach: "findings(type='web_host')"   # needs max_items (at most 50); the current finding is {{host.port}}
      as: host
      max_items: 10
      do: [{{capability: web_path_discovery, with: {{ports: ["{{host.port}}"]}}}}]
    - repeat_until: "count(type='vulnerability') >= 1"   # needs max_rounds (at most 10)
      max_rounds: 3
      do: [{{capability: vuln_scan}}]
  Conditions use findings(...), count(...), any(...), values(field=..., ...) with the filters type, severity, state,
  target, port, path, tool, title, contains; steps.<id>.ok / .findings; and == != < > ~ in and or not.
"""


@dataclass
class Outcome:
    feedback: str
    tag: str                          # what to write in the objective's tool-call list
    rejected: bool = False            # the reply was unusable (counts as a failed iteration)
    ran: bool = False                 # at least one capability ran
    ok: bool = False                  # at least one of them produced usable output
    findings: list = field(default_factory=list)


def render_block(reg: wf_registry.Registry, *, proposals_enabled: bool) -> str:
    """The WORKFLOWS part of the model's prompt ("" when there is nothing to show)."""
    if not reg.workflows and not proposals_enabled:
        return ""
    lines: list[str] = []
    if reg.workflows:
        lines.append('WORKFLOWS (each runs several tools for you in one action; reply {"workflow": "<id>"}, adding "options": {...} for the options listed):')
        for wf in reg.workflows.values():
            caps = sorted({n.capability for n in walk(wf.steps) if isinstance(n, Step)})
            desc = sanitize_untrusted(wf.description or wf.name, 160)
            lines.append(f"  {wf.id}: {desc} (at most {wf.max_runs} runs; uses {', '.join(caps)})")
            for p in wf.params.values():
                lines.append(f"      option {describe_param(p)}")
    if proposals_enabled:
        lines.append(_FORMAT_HELP.format())
    return "\n".join(lines) + "\n"


def summarize(result: WorkflowResult) -> str:
    """What the model is told about a finished workflow: the status, then one line per entry, within a budget."""
    lines = [sanitize_untrusted(line, 300) for line in result.render().splitlines()]
    head, body = lines[0], lines[1:]
    kept, used = [head], len(head)
    for i, line in enumerate(body):
        if i >= _MAX_FEEDBACK_LINES or used + len(line) + 1 > _MAX_FEEDBACK_CHARS:
            kept.append(f"... and {len(body) - i} more entries")
            break
        kept.append(line)
        used += len(line) + 1
    # One line at a time: sanitising the whole text would fold the lines into one.
    return "\n".join(kept)


class WorkflowTool:
    def __init__(self, executor, memory, settings, audit: Callable[..., Any] | None = None,
                 on_proposed: Callable[[wf_registry.Proposal], None] | None = None) -> None:
        self._executor = executor
        self._on_proposed = on_proposed
        self._memory = memory
        self._settings = settings
        self._audit = audit
        self._proposed: dict[str, int] = {}

    @property
    def proposals_enabled(self) -> bool:
        return getattr(self._settings, "workflow_proposals_enabled", False) is True

    def registry(self) -> wf_registry.Registry:
        """Read from disk each time, so a workflow the operator approves mid-run becomes callable."""
        return wf_registry.load_registry()

    def block(self) -> str:
        return render_block(self.registry(), proposals_enabled=self.proposals_enabled)

    async def handle(
        self, choice: dict, *, engagement, target_type, engagement_id: str, target: str, guard: LoopGuard,
        is_cancelled: Callable[[], bool] | None = None,
    ) -> Outcome:
        if "propose_workflow" in choice:
            return self._propose(choice["propose_workflow"], engagement_id)
        return await self._run(choice.get("workflow"), choice.get("options"), engagement, target_type, engagement_id,
                               target, guard, is_cancelled)

    # ── proposing ──────────────────────────────────────────────────────────
    def _propose(self, text: Any, engagement_id: str) -> Outcome:
        if not self.proposals_enabled:
            return Outcome("Your reply was rejected: workflow proposals are not enabled for this engagement. "
                           "Use the tools or installed workflows listed.", "workflow:proposal-disabled", rejected=True)
        if not isinstance(text, str) or not text.strip():
            return Outcome('Your reply was rejected: "propose_workflow" must be the workflow YAML as a string.',
                           "workflow:proposal-invalid", rejected=True)
        if self._proposed.get(engagement_id, 0) >= MAX_PROPOSALS_PER_ENGAGEMENT:
            return Outcome(f"Your reply was rejected: at most {MAX_PROPOSALS_PER_ENGAGEMENT} workflow proposals per "
                           "engagement. Use the tools or installed workflows listed.", "workflow:proposal-limit",
                           rejected=True)
        try:
            prop = wf_registry.propose(text, engagement_id=engagement_id, proposed_by="model", audit=self._audit)
        except WorkflowError as exc:
            return Outcome(f"The proposed workflow was not saved: {sanitize_untrusted(str(exc), 500)}. "
                           "Fix it and propose again, or continue with the tools.", "workflow:proposal-invalid",
                           rejected=True)
        self._proposed[engagement_id] = self._proposed.get(engagement_id, 0) + 1
        if self._on_proposed is not None:
            try:                       # tells the operator now; the answer (if any) is read back from the registry
                self._on_proposed(prop)
            except Exception:  # noqa: BLE001 - the proposal is saved either way
                logger.warning("proposal %s: the operator could not be asked", prop.id, exc_info=True)
            state = self._state(prop.id)
            if state == "installed":
                return Outcome(f"Workflow {prop.id!r} was proposed and the operator approved it: it is installed "
                               "and you may call it from your next action.", "workflow:approved")
            if state == "rejected":
                return Outcome(f"Workflow {prop.id!r} was proposed and the operator rejected it. Continue with the "
                               "tools and workflows that are available.", "workflow:rejected")
        return Outcome(f"Workflow {prop.id!r} was saved as a proposal (at most {prop.workflow.max_runs} runs). "  # type: ignore[union-attr]
                       f"It cannot run until the operator approves it (redops workflow approve {prop.id}). "
                       "Continue with the tools and workflows that are available now.", "workflow:proposed")

    @staticmethod
    def _state(pid: str) -> str:
        """installed | rejected | pending: what became of a proposal after the operator was asked."""
        if pid in wf_registry.load_registry().workflows:
            return "installed"
        return "pending" if (wf_registry.proposals_dir() / f"{pid}.yaml").exists() else "rejected"

    # ── running ────────────────────────────────────────────────────────────
    async def _run(self, workflow_id: Any, options: Any, engagement, target_type, engagement_id: str, target: str,
                   guard: LoopGuard, is_cancelled) -> Outcome:
        reg = self.registry()
        wf = reg.get(workflow_id) if isinstance(workflow_id, str) else None
        if wf is None:
            known = ", ".join(reg.workflows) or "(none installed)"
            shown = sanitize_untrusted(str(workflow_id), 60)
            return Outcome(f"Your reply was rejected: {shown!r} is not an installed workflow. "
                           f"Installed workflows: {known}.", "workflow:unknown", rejected=True)
        try:
            if options is not None and not isinstance(options, dict):
                raise OptionError('"options" must be an object')
            wf = bind(wf, options)
        except OptionError as exc:
            declared = "; ".join(describe_param(p) for p in wf.params.values()) or "none"
            return Outcome(f"Your reply was rejected: {sanitize_untrusted(str(exc), 300)}. "
                           f"Options of {wf.id}: {sanitize_untrusted(declared, 400)}.", "workflow:bad-options",
                           rejected=True)
        refusal = guard.admit(f"workflow:{wf.id}", target, dict(wf.values))
        if refusal:
            return Outcome(f"workflow {wf.id} was not run: {sanitize_untrusted(refusal, 300)}",
                           f"workflow:{wf.id}:loop_guard", rejected=True)
        runner = WorkflowRunner(
            self._executor, StoreFindings(self._memory, engagement_id), engagement=engagement,
            target_type=target_type, engagement_id=engagement_id, guard=guard, record=self._audit,
            is_cancelled=is_cancelled,
            agent_off="an agent step is run only from a workflow the operator starts (redops start --workflow), "
                      "not from one the model called")
        result = await runner.run(wf)
        ok_steps = result.counts().get("ok", 0)
        if result.stop_reason:
            guard.stop_reason = guard.stop_reason or result.stop_reason
        logger.info("[CyberAgent] workflow %s: %s, %d runs, %d findings", wf.id, result.status, result.runs,
                    len(result.findings))
        return Outcome(summarize(result), f"workflow:{wf.id}:{result.status}", ran=result.runs > 0,
                       ok=ok_steps > 0, findings=list(result.findings))
