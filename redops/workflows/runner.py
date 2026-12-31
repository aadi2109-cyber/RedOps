"""
runner.py — walk a ``Workflow`` and run its steps.

The runner is plain code: it needs no model. Every capability step goes through
``TaskExecutor`` (and so the ExecutionEngine), never to an adapter directly, so scope, OPSEC,
approval gates, the audit ledger and LoopGuard apply to every iteration. The runner adds only
control flow: conditions, else, on_failure, foreach and repeat_until, each with a ceiling.

What the runner will not do: choose a target (every step runs against the engagement target),
set scope/approvals/limits (options are validated with the same allowlist the model's are), or
run more steps than the file's computed maximum.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any, Awaitable, Callable

from redops.adapters.results import USABLE_STATUSES
from redops.core.task_contract import LoopGuard, TaskContractError, validate_llm_options
from redops.workflows import expr
from redops.workflows.model import Agent, Foreach, Node, Repeat, Step, Workflow
from redops.workflows.options import missing

logger = logging.getLogger(__name__)
AgentCall = Callable[[Agent, int], Awaitable[Any]]   # (node, most capability runs it may cause) -> ObjectiveReport | None
_WHOLE = re.compile(r"^\{([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\}$")
_ANY = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\}")


@dataclass
class Record:
    path: str                  # where in the file, e.g. ports > probe > hosts[2] > paths
    kind: str                  # step | foreach | repeat | condition
    status: str                # engine status, or skipped | refused | error | stopped
    capability: str = ""
    tool: str = ""
    detail: str = ""
    findings: int = 0


@dataclass
class WorkflowResult:
    workflow_id: str
    status: str = "complete"   # complete | partial | stopped
    records: list[Record] = field(default_factory=list)
    runs: int = 0
    stop_reason: str = ""
    findings: list = field(default_factory=list)   # what the steps produced, for the caller's totals

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for r in self.records:
            if r.kind in ("step", "agent"):
                key = "ok" if r.status in USABLE_STATUSES else r.status
                out[key] = out.get(key, 0) + 1
        return out

    def render(self) -> str:
        head = f"WORKFLOW {self.workflow_id}: {self.status.upper()}, {self.runs} capability runs"
        if self.stop_reason:
            head += f" (stopped: {self.stop_reason})"
        lines = [head]
        for r in self.records:
            what = f"{r.capability}{' via ' + r.tool if r.tool else ''}" if r.kind == "step" else r.kind
            more = f" - {r.detail}" if r.detail else ""
            n = f", {r.findings} findings" if r.kind in ("step", "agent") and r.findings else ""
            lines.append(f"  [{r.status}] {r.path}: {what}{n}{more}")
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {"workflow": self.workflow_id, "status": self.status, "runs": self.runs,
                "stop_reason": self.stop_reason, "counts": self.counts(),
                "records": [vars(r) for r in self.records]}


class _Stop(Exception):
    """End the whole workflow (cancel, ceiling)."""


class WorkflowRunner:
    def __init__(
        self, executor, findings, *, engagement, target_type, engagement_id: str,
        guard: LoopGuard | None = None, record: Callable[..., None] | None = None,
        is_cancelled: Callable[[], bool] | None = None,
        agent: AgentCall | None = None, agent_off: str = "",
    ) -> None:
        self._executor = executor
        self._findings = findings
        self._engagement = engagement
        self._target_type = target_type
        self._engagement_id = engagement_id
        self._guard = guard
        self._audit = record
        self._cancelled = is_cancelled or (lambda: False)
        # None: agent steps are skipped and the record says why (no model for this run, or a workflow the model called)
        self._agent = agent
        self._agent_off = agent_off or "no model is available to run an agent step here"
        self._result: WorkflowResult
        self._wf: Workflow
        self._steps: dict[str, dict]

    async def run(self, wf: Workflow) -> WorkflowResult:
        from redops.workflows.model import walk
        self._wf = wf
        self._result = WorkflowResult(wf.id)
        self._steps = {n.id: {"status": "not_run", "ok": False, "ran": False, "findings": 0}
                       for n in walk(wf.steps) if isinstance(n, (Step, Agent))}
        absent = missing(wf)
        if absent:      # the callers bind first and refuse; this keeps a direct caller from running without them
            self._result.status = "stopped"
            self._result.stop_reason = f"required option(s) not set: {', '.join(absent)}"
            self._note(wf.id, "workflow", "stopped", detail=self._result.stop_reason)
            return self._result
        try:
            await self._nodes(wf.steps, wf.id, {"opt": dict(wf.values)})
        except _Stop as stop:
            self._result.status, self._result.stop_reason = "stopped", str(stop)
            self._note(wf.id, "workflow", "stopped", detail=str(stop))
        return self._result

    # bookkeeping ---------------------------------------------------------
    def _note(self, path: str, kind: str, status: str, **kw) -> Record:
        rec = Record(path=path, kind=kind, status=status, **kw)
        self._result.records.append(rec)
        if status not in USABLE_STATUSES and status not in ("skipped", "stopped") and self._result.status == "complete":
            self._result.status = "partial"
        if self._audit:
            try:
                self._audit("workflow_step", engagement_id=self._engagement_id, workflow=self._wf.id,
                            path=path, kind=kind, status=status, capability=rec.capability, tool=rec.tool,
                            detail=rec.detail[:300], findings=rec.findings)
            except Exception:  # noqa: BLE001 - the engine's own ledger already holds the task record
                logger.warning("workflow audit record failed for %s", path, exc_info=True)
        return rec

    def _env(self, names: dict) -> expr.Env:
        return expr.Env(self._findings, {**names, "steps": self._steps})

    def _check(self, node: Node, tree, names: dict, path: str, what: str):
        try:
            return expr.evaluate(tree, self._env(names)), True
        except expr.ExprError as exc:
            self._note(path, "condition", "error", detail=f"{what}: {exc}")
            return None, False

    # walking -------------------------------------------------------------
    async def _nodes(self, nodes: list[Node], path: str, names: dict) -> None:
        for n in nodes:
            await self._node(n, f"{path} > {n.id}", names)

    async def _node(self, n: Node, path: str, names: dict) -> None:
        if self._cancelled():
            raise _Stop("cancelled by the operator")
        if n.when is not None:
            value, ok = self._check(n, n.when, names, path, f"when {n.when_text!r}")
            if not ok:
                return
            if not value:
                self._note(path, "condition", "skipped", detail=f"condition not met: {n.when_text}")
                await self._nodes(n.otherwise, path + " else", names)
                return
        if isinstance(n, Step):
            await self._step(n, path, names)
        elif isinstance(n, Agent):
            await self._run_agent(n, path, names)
        elif isinstance(n, Foreach):
            await self._foreach(n, path, names)
        elif isinstance(n, Repeat):
            await self._repeat(n, path, names)

    async def _foreach(self, n: Foreach, path: str, names: dict) -> None:
        rows, ok = self._check(n, n.query, names, path, f"foreach {n.query_text!r}")
        if not ok:
            return
        if not rows:
            self._note(path, "foreach", "skipped", detail="no matching findings")
            return
        take = rows[: n.max_items]
        detail = f"{len(take)} of {len(rows)} matches" if len(rows) > len(take) else f"{len(take)} matches"
        self._note(path, "foreach", "ok", detail=detail + (f" (limit {n.max_items})" if len(rows) > len(take) else ""))
        for i, row in enumerate(take, 1):
            await self._nodes(n.body, f"{path}[{i}]", {**names, n.var: row})

    async def _repeat(self, n: Repeat, path: str, names: dict) -> None:
        rounds = min(n.max_rounds, len(n.values)) if n.values else n.max_rounds
        for i in range(1, rounds + 1):
            scope = {**names, "round": {"index": i, "value": n.values[i - 1] if n.values else None}}
            await self._nodes(n.body, f"{path}[round {i}]", scope)
            done, ok = self._check(n, n.until, scope, path, f"repeat_until {n.until_text!r}")
            if not ok:
                return
            if done:
                self._note(path, "repeat", "ok", detail=f"condition met after round {i}")
                return
        self._note(path, "repeat", "skipped", detail=f"condition not met after {rounds} rounds (limit {n.max_rounds})")

    # one capability run --------------------------------------------------
    def _fill(self, value: Any, names: dict) -> Any:
        if isinstance(value, str):
            whole = _WHOLE.match(value)
            if whole:
                return expr.lookup(tuple(whole.group(1).split(".")), names)
            return _ANY.sub(lambda m: str(expr.lookup(tuple(m.group(1).split(".")), names)), value)
        if isinstance(value, list):
            return [self._fill(v, names) for v in value]
        if isinstance(value, dict):
            return {k: self._fill(v, names) for k, v in value.items()}
        return value

    async def _step(self, n: Step, path: str, names: dict) -> None:
        meta = dict(capability=n.capability, tool=n.tool)
        try:
            # values taken from findings are target-controlled: they pass the same checks as a model's options
            options = validate_llm_options(n.capability, self._fill(n.options, names))
        except (TaskContractError, expr.ExprError) as exc:
            self._steps[n.id] = {"status": "refused", "ok": False, "ran": True, "findings": 0}
            self._note(path, "step", "refused", detail=str(exc), **meta)
            await self._nodes(n.on_failure, path + " on_failure", names)
            return
        if self._result.runs >= self._wf.max_runs:
            raise _Stop(f"run ceiling reached ({self._wf.max_runs})")
        objective = SimpleNamespace(
            id=f"workflow-{self._wf.id}", description=f"workflow {self._wf.id}: {n.id}", capabilities=[n.capability],
            gate=False, status="ACTIVE", success_criteria=[])
        try:
            result = await self._executor.execute(
                n.capability, options, self._engagement, self._target_type, objective, self._engagement_id,
                guard=self._guard, tool_id=n.tool or None, rationale=f"workflow {self._wf.id}, step {n.id}")
        except Exception as exc:  # noqa: BLE001 - one bad step must not end the workflow silently
            logger.warning("workflow step %s raised", path, exc_info=True)
            self._steps[n.id] = {"status": "error", "ok": False, "ran": True, "findings": 0}
            self._note(path, "step", "error", detail=f"{type(exc).__name__}: {exc}", **meta)
            await self._nodes(n.on_failure, path + " on_failure", names)
            return
        status = result.status
        if status == "loop_guard":
            reason = str(result.error or "")
            if "ceiling" in reason:
                raise _Stop(reason)
            self._steps[n.id] = {"status": "skipped", "ok": False, "ran": False, "findings": 0}
            self._note(path, "step", "skipped", detail=reason, **meta)
            return
        self._result.runs += 1
        ok = status in USABLE_STATUSES
        count = len(result.findings)
        self._result.findings.extend(result.findings)
        self._steps[n.id] = {"status": status, "ok": ok, "ran": True, "findings": count}
        self._note(path, "step", status, findings=count, detail="" if ok else str(result.error or ""), **meta)
        await self._nodes(n.then if ok else n.on_failure, path + (" then" if ok else " on_failure"), names)

    # one narrow agent ------------------------------------------------------
    async def _run_agent(self, n: Agent, path: str, names: dict) -> None:
        meta = dict(capability=", ".join(n.capabilities))
        if self._agent is None:
            self._steps[n.id] = {"status": "skipped", "ok": False, "ran": False, "findings": 0}
            self._note(path, "agent", "skipped", detail=self._agent_off, **meta)
            return
        left = self._wf.max_runs - self._result.runs
        if left <= 0:
            raise _Stop(f"run ceiling reached ({self._wf.max_runs})")
        try:
            report = await self._agent(n, min(n.max_tool_calls, left))
        except Exception as exc:  # noqa: BLE001 - one bad agent must not end the workflow silently
            logger.warning("workflow agent %s raised", path, exc_info=True)
            self._steps[n.id] = {"status": "error", "ok": False, "ran": True, "findings": 0}
            self._note(path, "agent", "error", detail=f"{type(exc).__name__}: {exc}", **meta)
            await self._nodes(n.on_failure, path + " on_failure", names)
            return
        if report is None:
            self._steps[n.id] = {"status": "skipped", "ok": False, "ran": False, "findings": 0}
            self._note(path, "agent", "skipped", detail="the model could not be used for this step", **meta)
            return
        # tools the agent actually ran count toward the file's run ceiling
        self._result.runs += sum(1 for t in report.tool_calls if not t.endswith((":rejected", ":unavailable")))
        ok = report.status == "completed"
        status = "success" if ok else (report.status if report.status in ("skipped",) else "failed")
        count = int(report.findings_count)
        self._steps[n.id] = {"status": status, "ok": ok, "ran": True, "findings": count}
        self._note(path, "agent", status, findings=count, detail=str(report.summary or "")[:300], **meta)
        await self._nodes(n.then if ok else n.on_failure, path + (" then" if ok else " on_failure"), names)
