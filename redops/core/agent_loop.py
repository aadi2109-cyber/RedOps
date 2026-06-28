from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass

from redops.core.events import (
    FAILURE_ESCALATED,
    GOAL_ACHIEVED,
    OPERATOR_ABORTED,
    Event,
)
from redops.core.planner import ExecutionPlan
from redops.core.target import detect_target_type


@dataclass
class EngagementResult:
    engagement_id: str
    status: str
    phases_completed: list[str]
    total_findings: int
    duration_seconds: float
    cost_summary: dict


class AgentLoop:
    """
    Observe → Plan → Execute → Update loop. No intelligence lives here.
    Goal tracking and objective management delegate to orchestrator.
    """

    def __init__(
        self, planner, execution_engine, memory_manager, event_bus, config,
        orchestrator=None,
    ) -> None:
        self._planner    = planner
        self._engine     = execution_engine
        self._memory     = memory_manager
        self._bus        = event_bus
        self._config     = config
        self._orchestrator = orchestrator
        self._aborted    = False
        self._goal_achieved = False
        self._failure_count = 0
        self._consecutive_failures = 0

        self._bus.subscribe(OPERATOR_ABORTED, self._on_abort)
        self._bus.subscribe(GOAL_ACHIEVED,    self._on_goal_achieved)

    def _on_abort(self, event) -> None:
        self._aborted = True

    def _on_goal_achieved(self, event) -> None:
        self._goal_achieved = True

    async def run(self, engagement) -> EngagementResult:
        start = time.monotonic()
        iteration = 0
        phases_completed: list[str] = []
        all_findings: list = []

        # Notify orchestrator of engagement start so it builds objectives
        if self._orchestrator:
            self._orchestrator.start_engagement(engagement)

        target_type = detect_target_type(
            getattr(engagement, "target", None) or getattr(engagement, "name", "")
        )
        engagement_id = getattr(engagement, "engagement_id", "") or getattr(engagement, "id", "")

        while True:
            if self._aborted or self._goal_achieved:
                break

            plan = await self._plan(engagement, target_type, engagement_id)

            if self._should_exit(plan, iteration):
                break

            if plan.gate_required:
                # Surface gate to CLI; the bus subscriber handles the prompt
                # Wait here — operator approval will un-gate via OPERATOR_APPROVED event
                # For now, break and let the CLI decide (non-interactive mode skips)
                break

            # Execute parallel group or sequential tasks
            results = await self._execute(plan)
            await self._update_memory(results, plan=plan, engagement_id=engagement_id)

            any_success = False
            for r in results:
                all_findings.extend(r.findings)
                if r.status == "success":
                    any_success = True
                    self._consecutive_failures = 0
                    task = next((t for t in plan.tasks if t.id == r.task_id), None)
                    if task and task.phase not in phases_completed:
                        phases_completed.append(task.phase)
                elif r.status in ("tool_error", "timeout", "parse_error"):
                    self._consecutive_failures += 1

            # Failure escalation
            if not any_success and results:
                self._failure_count += 1
                await self._maybe_escalate(engagement_id, plan, results)

            # Objective success check
            if self._orchestrator:
                obj = self._orchestrator.get_active_objective()
                if obj and self._objective_criteria_met(obj, all_findings):
                    obj.status = "COMPLETE"
                    advanced = self._orchestrator.advance_objective(engagement_id)
                    if not advanced:
                        break  # All objectives complete

            iteration += 1

        duration = time.monotonic() - start
        return EngagementResult(
            engagement_id=engagement_id,
            status=(
                "goal_achieved" if self._goal_achieved
                else "aborted" if self._aborted
                else "complete"
            ),
            phases_completed=phases_completed,
            total_findings=len(all_findings),
            duration_seconds=duration,
            cost_summary={},
        )

    async def _plan(self, engagement, target_type, engagement_id: str) -> ExecutionPlan:
        from redops.core.planner import PlannerInput

        obj = self._orchestrator.get_active_objective() if self._orchestrator else None
        operator_notes = self._orchestrator.get_operator_notes() if self._orchestrator else []

        plan_input = PlannerInput(
            engagement=engagement,
            target_type=str(target_type.value) if hasattr(target_type, "value") else str(target_type),
            objective=obj,
            memory=self._memory.get_snapshot(),
            operator_notes=operator_notes,
            engagement_id=engagement_id,
        )
        return self._planner.plan(plan_input)

    async def _execute(self, plan: ExecutionPlan) -> list:
        results = []
        if plan.parallel_group is not None:
            group_result = await self._engine.execute_group(plan.parallel_group)
            # Synthesize TaskResult-like objects from group result
            results.extend(group_result.results)
        else:
            for task in plan.tasks:
                result = await self._engine.execute_task(task)
                results.append(result)
        return results

    async def _update_memory(self, results: list, plan=None, engagement_id: str = "") -> None:
        # Build a task_id → capability map from sequential tasks and parallel group tasks
        task_cap_map: dict[str, str] = {}
        if plan:
            for t in plan.tasks:
                task_cap_map[t.id] = t.capability
            if plan.parallel_group:
                for t in plan.parallel_group.tasks:
                    task_cap_map[t.id] = t.capability

        for result in results:
            for finding in result.findings:
                self._memory.write_finding(finding)
            # Record successful capability run for graph traversal
            if result.status in ("success", "zero_results"):
                cap = task_cap_map.get(result.task_id)
                if cap and engagement_id:
                    self._memory.record_capability_run(
                        cap, engagement_id,
                        status="success" if result.status == "success" else "zero_results",
                    )

    async def _maybe_escalate(self, engagement_id: str, plan, results: list) -> None:
        obj = self._orchestrator.get_active_objective() if self._orchestrator else None
        if obj is None:
            return
        if self._consecutive_failures >= 2:
            failure_reason = "; ".join(
                r.error or r.status for r in results if r.status != "success"
            )
            self._bus.publish(Event(
                type=FAILURE_ESCALATED,
                engagement_id=engagement_id,
                publisher="agent_loop",
                payload={
                    "objective_id": obj.id,
                    "failure_type": "consecutive_failures",
                    "failure_reason": failure_reason,
                    "attempt_count": obj.attempt_count,
                },
            ))
            self._consecutive_failures = 0

    def _objective_criteria_met(self, objective, all_findings: list) -> bool:
        """Simple check: any VERIFIED/REPORTABLE finding whose type matches objective finding types."""
        if not getattr(objective, "capabilities", []):
            return False
        from redops.core.capability_registry import CAPABILITY_REGISTRY
        from redops.models.finding import FindingState
        obj_finding_types: set[str] = set()
        for cap_id in objective.capabilities:
            cap = CAPABILITY_REGISTRY.get(cap_id)
            if cap:
                obj_finding_types.update(cap.finding_types)
        for f in all_findings:
            f_state = getattr(f, "state", "observed")
            f_type  = getattr(f, "type", "")
            if f_state in (FindingState.VERIFIED, FindingState.REPORTABLE) and f_type in obj_finding_types:
                return True
        return False

    def _should_exit(self, plan: ExecutionPlan, iteration: int) -> bool:
        max_iter = getattr(getattr(self._config, "planner", None), "max_loop_iterations", 50)
        if iteration >= max_iter:
            return True
        if not plan.tasks and plan.parallel_group is None and not plan.gate_required:
            return True
        if self._aborted or self._goal_achieved:
            return True
        return False
