"""
TaskExecutor — run one capability through the ExecutionEngine and record the outcome.

No LLM is involved here. CyberAgent (model-chosen tools), the investigation driver
(fixed playbooks) and, later, workflow runs all go through this one path, so scope
checks, OPSEC, gates, the audit ledger and LoopGuard apply to every one of them.
"""
from __future__ import annotations

from redops.adapters.results import USABLE_STATUSES
from redops.core.execution_engine import TaskResult
from redops.core.task_contract import LoopGuard

# Not outcomes of the capability itself: retried after prerequisites / refused before running.
NOT_RECORDED = frozenset({"prereq_blocked", "loop_guard"})


class TaskExecutor:
    def __init__(self, planner, execution_engine, memory_manager) -> None:
        self._planner = planner
        self._engine = execution_engine
        self._memory = memory_manager

    async def execute(
        self, cap_id: str, options: dict, engagement, target_type, objective, engagement_id: str,
        guard: LoopGuard | None = None, tool_id: str | None = None, rationale: str = "",
    ) -> TaskResult:
        """Run one capability through the ExecutionEngine and record the run and its findings.

        ``tool_id`` pins the capability to one tool. The caller must have validated it
        (it is never read from LLM options); the engine still resolves it against the
        installed tools and the OPSEC level.
        """
        from redops.core.capability_registry import get_capability

        options = dict(options)
        eng_target = str(getattr(engagement, "target", "") or "")
        if guard is not None:
            refusal = guard.admit(cap_id, eng_target, options)
            if refusal:
                return TaskResult(task_id="", status="loop_guard", error=refusal)
        capability = get_capability(cap_id)
        task = self._planner.make_task(
            capability,
            engagement,
            target_type,
            objective=objective,
            engagement_id=engagement_id,
            llm_options=options,
            rationale=rationale or f"CyberAgent selected {cap_id}",
        )
        if tool_id:
            task.tool_id = tool_id
        result = await self._engine.execute_task(task)
        if guard is not None and result.status == "prereq_blocked":
            guard.forget(cap_id, eng_target, options)  # will be retried after its prerequisites
        if result.status in USABLE_STATUSES or result.status not in NOT_RECORDED:
            # Failed/blocked runs are recorded too, so the planning context's FAILED
            # line tells the model what did not work. Completion checks only count
            # USABLE_STATUSES, so recording a failure never satisfies a prerequisite.
            self._memory.record_capability_run(cap_id, engagement_id, status=result.status)
        for finding in result.findings:
            self._memory.write_finding(finding)
        return result
