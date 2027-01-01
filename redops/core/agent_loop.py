from __future__ import annotations

from redops.adapters.results import USABLE_STATUSES

import asyncio
import time
from dataclasses import dataclass, field

from redops.core.events import (
    FAILURE_ESCALATED,
    GOAL_ACHIEVED,
    HOST_FANOUT,
    OPERATOR_ABORTED,
    Event,
)
import dataclasses
import logging

from redops.core import host_fanout
from redops.core.planner import ExecutionPlan
from redops.core.task_contract import LoopGuard
from redops.core.target import detect_target_type

# Statuses where the same capability run against the same options will always
# produce the same result again: retrying teaches the graph-walk nothing, so a
# capability that ends in one of these is excluded from later candidates for
# the rest of the engagement instead of being offered again (which would just
# repeat until LoopGuard's duplicate-task check stopped the whole run).
_DETERMINISTIC_BLOCK_STATUSES = frozenset({
    "scope_blocked", "opsec_blocked", "capability_unavailable", "invalid_task",
})


@dataclass
class EngagementResult:
    engagement_id: str
    status: str
    phases_completed: list[str]
    total_findings: int
    duration_seconds: float
    cost_summary: dict
    failed_objectives: list[str] = field(default_factory=list)
    # Capabilities of an objective that never ran, with the reason: {objective, capability, reason}.
    unrun_capabilities: list[dict] = field(default_factory=list)


class AgentLoop:
    """
    Observe → Plan → Execute → Update loop. No intelligence lives here.
    Goal tracking and objective management delegate to orchestrator.

    When a CyberAgent is wired in (via set_cyber_agent), it takes over
    per-objective execution with LLM tool-calling instead of graph-walk.
    Falls back to the original graph-walk path transparently.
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
        self._cyber_agent = None   # set via set_cyber_agent() when LLM available
        self._workflow = None      # a workflow file the operator attached, run before the objectives
        self._workflow_audit = None
        self.workflow_result = None
        self._fanned_out: set[str] = set()      # objective ids whose discovered hosts were handled
        self._fanned_hosts: set[str] = set()    # hosts already scanned by a fan-out

        self._bus.subscribe(OPERATOR_ABORTED, self._on_abort)
        self._bus.subscribe(GOAL_ACHIEVED,    self._on_goal_achieved)

    def set_cyber_agent(self, cyber_agent) -> None:
        self._cyber_agent = cyber_agent

    def set_workflow(self, workflow, audit=None) -> None:
        """Run ``workflow`` (a validated redops.workflows Workflow) at the start of the engagement."""
        self._workflow = workflow
        self._workflow_audit = audit

    async def _run_start_workflow(self, engagement, engagement_id: str, target_type: str) -> None:
        """Run the attached workflow through the same executor and engine as every other task.
        A failure here is recorded and reported; the engagement carries on with its objectives."""
        from redops.core.task_executor import TaskExecutor
        from redops.workflows.findings import StoreFindings
        from redops.workflows.runner import WorkflowRunner

        wf = self._workflow
        log = logging.getLogger(__name__)
        target = getattr(engagement, "target", None) or getattr(engagement, "name", "")
        goal = getattr(engagement, "goal_description", "")
        agent = None
        off = "this run has no model (--no-llm, or no model route), and an agent step needs one"
        if self._cyber_agent and self._cyber_agent.is_available():
            async def agent(node, calls):  # noqa: E306 - narrow job: same engine path, lower ceilings
                return await self._cyber_agent.run_narrow(
                    dataclasses.replace(node, max_tool_calls=calls), engagement, engagement_id,
                    target, target_type, goal)
        runner = WorkflowRunner(
            TaskExecutor(self._planner, self._engine, self._memory), StoreFindings(self._memory, engagement_id),
            engagement=engagement, target_type=target_type, engagement_id=engagement_id,
            guard=LoopGuard(max_iterations=wf.max_runs, max_tool_calls=wf.max_runs),
            record=self._workflow_audit, is_cancelled=lambda: self._aborted, agent=agent, agent_off=off)
        log.info("[AgentLoop] running workflow %s (at most %d capability runs)", wf.id, wf.max_runs)
        try:
            self.workflow_result = await runner.run(wf)
        except Exception as exc:  # noqa: BLE001 - reported below; the objectives still run
            log.exception("[AgentLoop] workflow %s failed", wf.id)
            from redops.workflows.runner import WorkflowResult
            self.workflow_result = WorkflowResult(wf.id, status="partial", stop_reason=f"{type(exc).__name__}: {exc}")
            return
        log.info("[AgentLoop] workflow %s: %s, %d runs, %d findings", wf.id, self.workflow_result.status,
                 self.workflow_result.runs, len(self.workflow_result.findings))

    def _on_abort(self, event) -> None:
        self._aborted = True

    def _on_goal_achieved(self, event) -> None:
        self._goal_achieved = True

    async def run(self, engagement) -> EngagementResult:
        start = time.monotonic()
        phases_completed: list[str] = []
        all_findings: list = []
        unrun: list[dict] = []
        failed_objectives: list[str] = []

        # Notify orchestrator of engagement start so it builds objectives
        if self._orchestrator:
            self._orchestrator.start_engagement(engagement)

        target_type = detect_target_type(
            getattr(engagement, "target", None) or getattr(engagement, "name", "")
        )
        engagement_id = getattr(engagement, "engagement_id", "") or getattr(engagement, "id", "")
        target = getattr(engagement, "target", None) or getattr(engagement, "name", "")
        goal_description = getattr(engagement, "goal_description", "")

        if self._workflow is not None and not self._aborted:
            await self._run_start_workflow(
                engagement, engagement_id, str(target_type.value) if hasattr(target_type, "value") else str(target_type))

        # If CyberAgent is wired and available, use LLM-driven per-objective execution
        if self._cyber_agent and self._orchestrator and self._cyber_agent.is_available():
            return await self._run_with_cyber_agent(
                engagement, engagement_id, target,
                str(target_type.value) if hasattr(target_type, "value") else str(target_type),
                goal_description, start,
            )

        iteration = 0
        planner_cfg = getattr(self._config, "planner", None)
        guard = LoopGuard(
            max_iterations=getattr(planner_cfg, "max_loop_iterations", 50),
            max_tool_calls=getattr(planner_cfg, "max_tool_calls", 100),
        )
        self.stop_reason = ""
        # Capabilities that got a deterministic block this engagement (see
        # _DETERMINISTIC_BLOCK_STATUSES) and so are left out of later plans:
        # offering the identical task again would only repeat the same block.
        blocked_capabilities: set[str] = set()
        while True:
            if self._aborted or self._goal_achieved:
                break

            plan = await self._plan(engagement, target_type, engagement_id, blocked_capabilities)

            # Nothing in the active objective can run any more: settle it (naming what did not run)
            # and move to the next objective instead of ending the whole engagement.
            if not plan.tasks and plan.parallel_group is None and not plan.gate_required:
                # The objective's own capabilities are done: scan the hosts it discovered.
                await self._fan_out_hosts(
                    engagement, engagement_id,
                    str(target_type.value) if hasattr(target_type, "value") else str(target_type), unrun,
                )
                if self._settle_objective(engagement_id, target_type, unrun, failed_objectives):
                    iteration += 1
                    continue

            if self._should_exit(plan, iteration):
                break

            # Identical work offered again (e.g. a capability whose data-derived
            # options never change, so every attempt fails the same way) or a
            # tool-call/iteration ceiling.
            refusal = self._admit_plan(plan, guard)
            if refusal:
                if guard.stop_reason:
                    # A real ceiling (iterations/tool-calls): that is a run-wide
                    # safety limit, not about this one capability — stop here.
                    self.stop_reason = refusal
                    logging.getLogger(__name__).warning("[AgentLoop] stopping: %s", refusal)
                    break
                # Duplicate of identical work already attempted: offering it again
                # would just repeat the same outcome. Exclude this capability from
                # later plans and move on instead of ending the whole engagement.
                refused_tasks = list(plan.tasks)
                if plan.parallel_group is not None:
                    refused_tasks.extend(plan.parallel_group.tasks)
                obj = self._orchestrator.get_active_objective() if self._orchestrator else None
                for t in refused_tasks:
                    blocked_capabilities.add(t.capability)
                    unrun.append({
                        "objective": getattr(obj, "description", ""),
                        "capability": t.capability,
                        "reason": refusal,
                    })
                logging.getLogger(__name__).warning("[AgentLoop] %s", refusal)
                iteration += 1
                continue

            if plan.gate_required:
                # Surface gate to CLI; the bus subscriber handles the prompt
                # Wait here — operator approval will un-gate via OPERATOR_APPROVED event
                # For now, break and let the CLI decide (non-interactive mode skips)
                break

            # Execute parallel group or sequential tasks
            results = await self._execute(plan)
            await self._update_memory(results, plan=plan, engagement_id=engagement_id)

            plan_tasks = list(plan.tasks)
            if plan.parallel_group is not None:
                plan_tasks.extend(plan.parallel_group.tasks)

            any_success = False
            for r in results:
                all_findings.extend(r.findings)
                if r.status in ("success", "partial"):
                    any_success = True
                    self._consecutive_failures = 0
                    task = next((t for t in plan_tasks if t.id == r.task_id), None)
                    # A phase only counts as completed on full coverage; a partial
                    # run produced usable results but is not "done".
                    if r.status == "success" and task and task.phase not in phases_completed:
                        phases_completed.append(task.phase)
                elif r.status in ("tool_error", "timeout", "parse_error", "audit_blocked"):
                    self._consecutive_failures += 1
                if r.status in _DETERMINISTIC_BLOCK_STATUSES:
                    task = next((t for t in plan_tasks if t.id == r.task_id), None)
                    cap_id = getattr(task, "capability", None) or "?"
                    blocked_capabilities.add(cap_id)
                    obj = self._orchestrator.get_active_objective() if self._orchestrator else None
                    unrun.append({
                        "objective": getattr(obj, "description", ""),
                        "capability": cap_id,
                        "reason": f"blocked: {r.error or r.status}",
                    })
                    logging.getLogger(__name__).warning(
                        "[AgentLoop] %s blocked (%s); excluding it from later plans this engagement",
                        cap_id, r.error or r.status,
                    )

            # Failure escalation
            if not any_success and results:
                self._failure_count += 1
                await self._maybe_escalate(engagement_id, plan, results)

            iteration += 1

        duration = time.monotonic() - start
        return EngagementResult(
            engagement_id=engagement_id,
            status=(
                "goal_achieved" if self._goal_achieved
                else "aborted" if self._aborted
                else "failed" if failed_objectives
                else "partial" if unrun
                else "complete"
            ),
            phases_completed=phases_completed,
            total_findings=len(all_findings),
            duration_seconds=duration,
            cost_summary={},
            failed_objectives=failed_objectives,
            unrun_capabilities=unrun,
        )

    async def _fan_out_hosts(self, engagement, engagement_id: str, target_type_str: str, unrun: list,
                             objective=None) -> None:
        """Run the objective's per-host capabilities against every in-scope host recon discovered.

        Runs once per objective, after its own capabilities. Every discovered host gets a logged
        decision (scheduled, or skipped with the reason). There is no host cap. Each task goes
        through the ExecutionEngine, so scope, policy, opsec and gates apply as for any task."""
        log = logging.getLogger(__name__)
        obj = objective or (self._orchestrator.get_active_objective() if self._orchestrator else None)
        if obj is None or self._aborted:
            return
        obj_id = getattr(obj, "id", "")
        if obj_id in self._fanned_out:
            return
        obj_caps = list(getattr(obj, "capabilities", None) or [])
        caps = [c for c in host_fanout.FANOUT_CAPABILITIES if c in obj_caps]
        if "port_scan" not in caps:
            return
        self._fanned_out.add(obj_id)
        if target_type_str != "domain":
            log.info("[HostFanout] %s: target type %s has no discovered subdomains to scan", obj_id, target_type_str)
            return
        done = set(self._memory.get_completed_capabilities(engagement_id))
        if "port_scan" not in done:
            log.warning("[HostFanout] %s: the engagement target's port scan did not complete, so discovered "
                        "hosts are not scanned", obj_id)
            return

        apex = str(getattr(engagement, "target", "") or "")
        hosts = host_fanout.discover_hosts(self._memory.get_findings(engagement_id=engagement_id), apex)
        if not hosts:
            log.info("[HostFanout] %s: no subdomains discovered; nothing to fan out to", obj_id)
            return
        decisions = host_fanout.decide(hosts, self._engine.scope_gate, self._fanned_hosts,
                                       dns_ran="dns_resolution" in done)
        scheduled = [d for d in decisions if d.decision == "scheduled"]
        log.info("[HostFanout] %s: %d host(s) discovered, %d to scan, %d skipped",
                 obj_id, len(decisions), len(scheduled), len(decisions) - len(scheduled))
        for d in decisions:
            self._record_fanout_decision(engagement_id, d)

        from redops.core.capability_registry import get_capability
        scanned = 0
        for index, d in enumerate(scheduled, 1):
            if self._aborted:
                log.warning("[HostFanout] aborted by the operator before %s", d.host)
                break
            log.info("[HostFanout] host %d/%d: %s", index, len(scheduled), d.host)
            self._fanned_hosts.add(d.host)
            found: list = []
            for cap_id in caps:
                if self._aborted:
                    break
                overrides: dict = {}
                if cap_id == "http_probe":
                    ports = host_fanout.open_ports(found)
                    if not ports:
                        continue
                    overrides = {"ports": ports}
                elif cap_id == "web_path_discovery":
                    ports = host_fanout.http_ports(found)
                    if not ports:
                        log.info("[HostFanout] %s: no HTTP port found; %s skipped", d.host, cap_id)
                        continue
                    overrides = {"ports": ports}
                elif cap_id == "web_param_discovery":
                    urls = host_fanout.web_urls(found)
                    if not urls:
                        log.info("[HostFanout] %s: no web path found; %s skipped", d.host, cap_id)
                        continue
                    overrides = {"urls": urls, "ports": host_fanout.http_ports(found)}
                task = self._planner.make_task(
                    get_capability(cap_id), engagement, "domain", objective=obj, engagement_id=engagement_id,
                    rationale=f"host fan-out: {cap_id} on discovered host {d.host}",
                    target=d.host, overrides=overrides,
                )
                result = await self._engine.execute_task(task)
                for finding in result.findings:
                    self._memory.write_finding(finding)
                found.extend(result.findings)
                log.info("[HostFanout] %s: %s -> %s (%d finding(s))", d.host, cap_id, result.status,
                         len(result.findings))
                if result.status not in USABLE_STATUSES:
                    reason = result.error or result.status
                    unrun.append({"objective": getattr(obj, "description", obj_id),
                                  "capability": f"{cap_id} on {d.host}", "reason": f"{result.status}: {reason}"})
                    log.warning("[HostFanout] %s: %s did not complete (%s)", d.host, cap_id, reason)
                    if cap_id == "port_scan":
                        break   # nothing to build the web steps on
            scanned += 1

        skipped = [d for d in decisions if d.decision == "skipped"]
        self._memory.update_phase_summary(
            "host_fanout",
            f"host_fanout: {len(decisions)} discovered host(s), {scanned} scanned, {len(skipped)} skipped "
            f"({sum(1 for d in skipped if d.scope_related)} out of scope)",
        )

    def _record_fanout_decision(self, engagement_id: str, d) -> None:
        """Log, publish and audit one host decision; keep out-of-scope hosts as findings."""
        log = logging.getLogger(__name__)
        payload = {"host": d.host, "decision": d.decision, "reason": d.reason,
                   "sources": d.sources, "resolved": d.resolved}
        if d.decision == "skipped":
            log.info("[HostFanout] skipped %s: %s (found by %s)", d.host, d.reason, ", ".join(d.sources))
        self._bus.publish(Event(type=HOST_FANOUT, engagement_id=engagement_id, publisher="agent_loop",
                                payload=payload))
        self._engine.audit("host_fanout", engagement_id=engagement_id, **payload)
        if d.scope_related:
            from redops.models.finding import Finding
            self._memory.write_finding(Finding(
                engagement_id=engagement_id, phase="recon", title=d.host, severity="info",
                description=f"Discovered host not scanned: {d.reason}",
                evidence={"host": d.host, "reason": d.reason, "sources": d.sources, "resolved": d.resolved},
                type="out_of_scope_host", target=d.host, producing_tool="redops",
                producing_module="host_fanout",
            ))

    def _settle_objective(self, engagement_id: str, target_type, unrun: list, failed: list) -> bool:
        """The active objective has nothing left to run: record what never ran and why, close it
        (FAILED when none of its capabilities ran) and advance. False when there is no next objective."""
        obj = self._orchestrator.get_active_objective() if self._orchestrator else None
        if obj is None:
            return False
        ttype = str(target_type.value) if hasattr(target_type, "value") else str(target_type)
        wanted = list(getattr(obj, "capabilities", None) or [])
        done = self._memory.get_completed_capabilities(engagement_id)
        missing = [c for c in wanted if c not in done]
        for cap_id in missing:
            unrun.append({"objective": obj.description, "capability": cap_id,
                          "reason": self._planner.why_not_runnable(cap_id, ttype, done) or "did not complete"})
        status, reason = "COMPLETE", ""
        if wanted and len(missing) == len(wanted):
            reason = "no capability could run: " + "; ".join(
                f"{u['capability']} ({u['reason']})" for u in unrun[-len(missing):])
            status = "FAILED"
            obj.failure_reason = reason
            failed.append(f"{obj.description}: {reason}")
        return self._orchestrator.advance_objective(engagement_id, status=status, reason=reason)

    async def _run_with_cyber_agent(
        self,
        engagement,
        engagement_id: str,
        target: str,
        target_type_str: str,
        goal_description: str,
        start_time: float,
    ) -> EngagementResult:
        """CyberAgent path: LLM picks tools per objective, no graph-walk."""
        import logging as _logging
        _log = _logging.getLogger(__name__)
        all_findings: list = []
        failed_objectives: list[str] = []
        fanout_unrun: list[dict] = []
        last_obj = None
        baseline_done = False

        # Objectives run to completion even after a goal match: findings must still be
        # investigated. The goal status is kept and reported at the end.
        while not self._aborted:
            obj = self._orchestrator.get_active_objective()
            if obj is None:
                break
            last_obj = obj

            obj_desc = getattr(obj, "description", "")
            obj_gate = getattr(obj, "gate", False)

            if obj_gate and getattr(obj, "status", "") not in ("ACTIVE",):
                # Gate — surface to CLI and stop
                from redops.core.events import Event, GATE_REQUIRED
                self._bus.publish(Event(
                    type=GATE_REQUIRED,
                    engagement_id=engagement_id,
                    publisher="agent_loop",
                    payload={
                        "reason": f"Gate required before: {obj_desc}",
                        "objective_id": obj.id,
                    },
                ))
                break

            if not baseline_done:
                # Scan first: the LLM is only consulted once real port data exists. The scan is
                # an ordinary task (scope-checked, gated, audited). If it cannot run, the reason
                # is logged and the LLM proceeds without port data. It runs after the objective
                # gate check above, so a gated first objective still waits for its gate.
                baseline_done = True
                problem = await self._cyber_agent.run_baseline_scan(
                    engagement, engagement_id, target_type_str, obj,
                )
                if problem:
                    _log.warning("[CyberAgent] Continuing without baseline port scan (%s)", problem)

            _log.info("[CyberAgent] Starting objective: %s", obj_desc)
            report = await self._cyber_agent.run_objective(
                objective=obj,
                engagement=engagement,
                engagement_id=engagement_id,
                target=target,
                target_type=target_type_str,
                goal_description=goal_description,
            )

            if report is None:
                # CyberAgent became unavailable mid-run — fall back to graph-walk for remaining
                break

            all_findings_count = report.findings_count
            _log.info(
                "[CyberAgent] Objective %s: %s (%d findings, %d iterations)",
                obj.id, report.status, report.findings_count, report.iterations,
            )

            if report.status == "completed":
                await self._fan_out_hosts(engagement, engagement_id, target_type_str, fanout_unrun, objective=obj)

            # "skipped": the operator chose to skip it (e.g. a silent capture). Not a failure;
            # the skipped task still makes the run's verdict INCOMPLETE.
            if report.status not in ("completed", "skipped"):
                failed_objectives.append(f"{obj_desc or obj.id}: {report.summary or report.status}")
                _log.warning("[CyberAgent] Objective %s FAILED: %s", obj.id, report.summary)
            obj_status = {"completed": "COMPLETE", "skipped": "SKIPPED"}.get(report.status, "FAILED")
            advanced = self._orchestrator.advance_objective(
                engagement_id, status=obj_status,
                reason="" if report.status == "completed" else str(report.summary or report.status),
            )
            if not advanced:
                break

        # Investigate prioritized findings (per-finding playbooks, exploit steps gated).
        if not self._aborted and self._cyber_agent is not None:
            await self._run_investigations(engagement, engagement_id, target_type_str, last_obj)

        duration = time.monotonic() - start_time
        if self._goal_achieved:
            status = "goal_achieved"
        elif self._aborted:
            status = "aborted"
        elif failed_objectives:
            status = "failed"
        elif fanout_unrun:
            status = "partial"
        else:
            status = "complete"
        return EngagementResult(
            engagement_id=engagement_id,
            status=status,
            phases_completed=[],
            total_findings=len(self._memory.get_findings(engagement_id=engagement_id)),
            duration_seconds=duration,
            cost_summary={},
            failed_objectives=failed_objectives,
            unrun_capabilities=fanout_unrun,
        )

    async def _run_investigations(self, engagement, engagement_id: str, target_type_str: str, objective):
        """Drain this engagement's findings through the investigator. Returns the DrainReport."""
        import logging as _logging
        from redops.core.investigation_driver import InvestigationDriver
        from redops.core.investigator import StepResult
        _log = _logging.getLogger(__name__)
        cyber = self._cyber_agent
        findings = self._memory.get_findings(engagement_id=engagement_id)

        async def execute(step, finding):
            from redops.core.task_contract import TaskContractError
            try:
                result = await cyber._execute_capability(
                    step.capability, dict(step.options), engagement, target_type_str, objective, engagement_id,
                )
            except TaskContractError as exc:
                # One bad step blocks that investigation; the run still finishes and reports.
                _log.warning("investigation step %s rejected: %s", step.name, exc)
                return StepResult(ok=False, evidence={"status": "contract_rejected", "error": str(exc)})
            new_findings = [f if isinstance(f, dict) else vars(f) for f in result.findings]
            return StepResult(
                ok=result.status in ("success", "zero_results"),  # partial is not a clean pass
                evidence={"status": result.status},
                child_findings=new_findings,
            )

        report = await InvestigationDriver(findings, execute).drain()
        from redops.core.events import Event, INVESTIGATION_COMPLETED
        # The ledger only records explicit emit() calls, not bus events, so write it directly.
        ledger = getattr(self._orchestrator, "_audit", None) if self._orchestrator else None
        for res in report.results:
            if ledger is not None:
                ledger.emit(
                    "investigation_completed",
                    engagement_id=engagement_id,
                    finding_id=res.finding_id,
                    playbook=res.playbook or "",
                    new_status=res.new_status,
                    steps_run=res.steps_run,
                    pending_approvals=[s.name for s in res.pending_approvals],
                )
            self._bus.publish(Event(
                type=INVESTIGATION_COMPLETED,
                engagement_id=engagement_id,
                publisher="investigator",
                payload={
                    "finding_id": res.finding_id,
                    "playbook": res.playbook,
                    "new_status": res.new_status,
                    "steps_run": res.steps_run,
                    "pending_approvals": [s.name for s in res.pending_approvals],
                },
            ))
        _log.info(
            "[Investigate] investigated=%d verified=%d blocked=%d pending_approval=%d",
            len(report.investigated), len(report.verified), len(report.blocked), len(report.pending),
        )
        return report

    async def _plan(
        self, engagement, target_type, engagement_id: str,
        blocked_capabilities: "set[str] | frozenset[str]" = frozenset(),
    ) -> ExecutionPlan:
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
            blocked_capabilities=frozenset(blocked_capabilities),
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
            if result.status in USABLE_STATUSES:
                cap = task_cap_map.get(result.task_id)
                if cap and engagement_id:
                    self._memory.record_capability_run(cap, engagement_id, status=result.status)
                    # Write a compact phase summary so LLM context stays informative
                    n = len(result.findings)
                    if result.status == "partial":
                        r = result.result
                        summary = (f"{cap}: PARTIAL coverage ({r.completed}/{r.attempted} operations ok, "
                                   f"{r.failed} failed), {n} findings") if r else f"{cap}: partial, {n} findings"
                    elif result.status == "zero_results":
                        summary = f"{cap}: ran, no findings"
                    elif n == 0:
                        summary = f"{cap}: completed"
                    else:
                        # Compact one-line per finding type count
                        type_counts: dict[str, int] = {}
                        for f in result.findings:
                            ftype = getattr(f, "type", "finding") or "finding"
                            type_counts[ftype] = type_counts.get(ftype, 0) + 1
                        type_str = ", ".join(f"{v}×{k}" for k, v in type_counts.items())
                        summary = f"{cap}: {n} findings ({type_str})"
                    self._memory.update_phase_summary(cap, summary)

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
        """Parse and evaluate all success_criteria strings for the objective."""
        criteria = getattr(objective, "success_criteria", [])
        if not criteria:
            return False
        return all(self._criterion_satisfied(c, all_findings) for c in criteria)

    def _criterion_satisfied(self, criterion: str, findings: list) -> bool:
        """
        Parses criteria of the form:
          "at_least_N_<state>:<type>[:<field><op><value>]"
          "goal_condition_matched"
        """
        if criterion == "goal_condition_matched":
            return self._goal_achieved

        parts = criterion.split(":")
        count_state = parts[0]                          # e.g. "at_least_1_observed"
        finding_type = parts[1] if len(parts) > 1 else ""  # e.g. "vulnerability"
        extra_filter = parts[2] if len(parts) > 2 else ""  # e.g. "cvss>=7.0"

        # parse "at_least_N_state"
        _, _, rest = count_state.partition("at_least_")
        num_str, _, required_state = rest.partition("_")
        min_count = int(num_str) if num_str.isdigit() else 1

        matched = 0
        for f in findings:
            if finding_type and getattr(f, "type", "") != finding_type:
                continue
            if required_state:
                f_state = getattr(f, "state", "observed")
                # "reportable" satisfies any lower state requirement
                state_rank = {"observed": 0, "verified": 1, "reportable": 2}
                required_rank = state_rank.get(required_state, 0)
                if state_rank.get(f_state, 0) < required_rank:
                    continue
            if extra_filter and not self._eval_filter(extra_filter, f):
                continue
            matched += 1

        return matched >= min_count

    def _eval_filter(self, filter_expr: str, finding) -> bool:
        """Evaluates simple field comparisons like 'cvss_score>=7.0'."""
        for op in (">=", "<=", ">", "<", "=="):
            if op in filter_expr:
                field, _, val_str = filter_expr.partition(op)
                try:
                    lhs = float(getattr(finding, field.strip(), 0) or 0)
                    rhs = float(val_str.strip())
                    return {">=": lhs >= rhs, "<=": lhs <= rhs, ">": lhs > rhs,
                            "<": lhs < rhs, "==": lhs == rhs}[op]
                except (ValueError, TypeError):
                    return False
        return True

    @staticmethod
    def _admit_plan(plan: ExecutionPlan, guard: LoopGuard) -> str | None:
        tasks = list(plan.tasks)
        if plan.parallel_group is not None:
            tasks.extend(plan.parallel_group.tasks)
        for t in tasks:
            refusal = guard.admit(t.capability, t.target, t.options)
            if refusal:
                return refusal
        return None

    def _should_exit(self, plan: ExecutionPlan, iteration: int) -> bool:
        max_iter = getattr(getattr(self._config, "planner", None), "max_loop_iterations", 50)
        if iteration >= max_iter:
            return True
        if not plan.tasks and plan.parallel_group is None and not plan.gate_required:
            return True
        if self._aborted or self._goal_achieved:
            return True
        return False
