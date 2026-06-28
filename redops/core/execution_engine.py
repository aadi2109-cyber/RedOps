from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from uuid import uuid4

from redops.core.capability_registry import get_capability
from redops.core.events import (
    Event,
    FINDING_CREATED,
    PARALLEL_GROUP_COMPLETE,
    PARALLEL_GROUP_STARTED,
    SCOPE_REJECTED,
    TASK_COMPLETED,
    TASK_FAILED,
    TASK_STARTED,
    TOOL_COMPLETED,
    TOOL_FAILED,
    TOOL_STARTED,
    CAPABILITY_UNAVAILABLE,
)
from redops.core.opsec import get_policy
from redops.core.scope_gate import ScopeViolation


class InvalidFinding(ValueError):
    pass


RETRYABLE     = {"tool_error", "parse_error"}
NON_RETRYABLE = {"scope_blocked", "timeout", "zero_results", "opsec_blocked", "capability_unavailable"}


@dataclass
class TaskResult:
    task_id: str
    status: str   # success|zero_results|scope_blocked|timeout|tool_error|parse_error|capability_unavailable|opsec_blocked
    findings: list = field(default_factory=list)
    raw_output: dict = field(default_factory=dict)
    duration_ms: int = 0
    error: str | None = None


@dataclass
class GroupResult:
    group_id: str
    findings: list = field(default_factory=list)
    results: list[TaskResult] = field(default_factory=list)


@dataclass
class ParallelTaskGroup:
    id: str
    tasks: list
    merge_strategy: str   # "union_dedup" | "intersection" | "all"
    then: "object | None" = None


class ExecutionEngine:
    def __init__(self, scope_gate, plugin_registry, event_bus, runbook=None) -> None:
        self._scope_gate = scope_gate
        self._registry   = plugin_registry
        self._bus        = event_bus
        self._runbook    = runbook

    async def execute_task(self, task) -> TaskResult:
        engagement_id = getattr(task, "engagement_id", "") or ""
        self._publish(Event(
            type=TASK_STARTED,
            engagement_id=engagement_id,
            publisher="execution_engine",
            payload={"task_id": task.id, "capability": task.capability, "target": task.target},
        ))

        # 1. Scope gate — centralized, only place this is called
        try:
            self._scope_gate.check(task.target)
        except ScopeViolation as exc:
            self._publish(Event(
                type=SCOPE_REJECTED,
                engagement_id=engagement_id,
                publisher="execution_engine",
                payload={"target": task.target, "reason": str(exc)},
            ))
            result = TaskResult(
                task_id=task.id, status="scope_blocked", error=str(exc),
            )
            self._publish(Event(
                type=TASK_FAILED, engagement_id=engagement_id,
                publisher="execution_engine",
                payload={"task_id": task.id, "reason": str(exc)},
            ))
            return result

        # 2. Resolve adapter from capability
        opsec_level = getattr(self._runbook, "opsec_level", "NORMAL") if self._runbook else "NORMAL"
        opsec = get_policy(opsec_level)
        target_type = getattr(task, "target_type", None)
        adapter = self._registry.resolve(task.capability, target_type, opsec)
        if adapter is None:
            self._publish(Event(
                type=CAPABILITY_UNAVAILABLE, engagement_id=engagement_id,
                publisher="execution_engine",
                payload={"capability": task.capability, "opsec_level": opsec_level},
            ))
            result = TaskResult(
                task_id=task.id, status="capability_unavailable",
                error=f"No tool available for capability={task.capability}",
            )
            self._publish(Event(
                type=TASK_FAILED, engagement_id=engagement_id,
                publisher="execution_engine",
                payload={"task_id": task.id, "reason": result.error},
            ))
            return result

        # 3. Attach opsec to adapter
        adapter.opsec_policy = opsec

        # 4. Run with retry on retryable failures
        result = await self._run_with_retry(adapter, task, engagement_id)
        self._publish(Event(
            type=TASK_COMPLETED if result.status == "success" else TASK_FAILED,
            engagement_id=engagement_id,
            publisher="execution_engine",
            payload={"task_id": task.id, "status": result.status,
                     "finding_count": len(result.findings)},
        ))
        return result

    async def _run_with_retry(self, adapter, task, engagement_id: str) -> TaskResult:
        for attempt in range(2):
            result = await self._run_once(adapter, task, engagement_id)
            if result.status not in RETRYABLE or attempt == 1:
                break
            await asyncio.sleep(5)
        return result

    async def _run_once(self, adapter, task, engagement_id: str) -> TaskResult:
        loop = asyncio.get_event_loop()
        start = loop.time()
        try:
            adapter.prepare()
            self._publish(Event(
                type=TOOL_STARTED, engagement_id=engagement_id,
                publisher="execution_engine",
                payload={"tool": adapter.name, "target": task.target},
            ))

            proc = await asyncio.wait_for(
                loop.run_in_executor(None, adapter.execute, task.target, task.options),
                timeout=adapter.timeout_seconds,
            )
            raw_out = adapter.capture_stdout(proc)
            raw_err = adapter.capture_stderr(proc)
            parsed  = adapter.parse(raw_out)
            normed  = adapter.normalize(parsed)

            # Validate finding types against capability contract
            cap = get_capability(task.capability)
            findings = adapter.produce_findings(normed, engagement_id)
            for f in findings:
                f_type = getattr(f, "type", "") or (f.get("type", "") if isinstance(f, dict) else "")
                if f_type and f_type not in cap.finding_types:
                    raise InvalidFinding(
                        f"{cap.id} cannot produce finding type {f_type!r} "
                        f"(allowed: {cap.finding_types})"
                    )
                # Publish with finding_id for lifecycle subscription
                f_id = getattr(f, "finding_id", None) or (f.get("finding_id") if isinstance(f, dict) else None)
                self._publish(Event(
                    type=FINDING_CREATED, engagement_id=engagement_id,
                    publisher="execution_engine",
                    payload={"finding_id": f_id,
                             "finding": f if isinstance(f, dict) else vars(f)},
                ))

            self._publish(Event(
                type=TOOL_COMPLETED, engagement_id=engagement_id,
                publisher="execution_engine",
                payload={"tool": adapter.name, "finding_count": len(findings)},
            ))
            duration_ms = int((loop.time() - start) * 1000)
            status = "success" if findings else "zero_results"
            return TaskResult(
                task_id=task.id, status=status, findings=findings,
                raw_output={"stdout": raw_out, "stderr": raw_err},
                duration_ms=duration_ms,
            )

        except asyncio.TimeoutError:
            return TaskResult(
                task_id=task.id, status="timeout", findings=[],
                error=f"{adapter.name} exceeded {adapter.timeout_seconds}s",
                duration_ms=int((loop.time() - start) * 1000),
            )
        except InvalidFinding as exc:
            return TaskResult(
                task_id=task.id, status="parse_error", findings=[], error=str(exc),
                duration_ms=int((loop.time() - start) * 1000),
            )
        except Exception as exc:
            self._publish(Event(
                type=TOOL_FAILED, engagement_id=engagement_id,
                publisher="execution_engine",
                payload={"tool": getattr(adapter, "name", "unknown"), "error": str(exc)},
            ))
            return TaskResult(
                task_id=task.id, status="tool_error", findings=[], error=str(exc),
                duration_ms=int((loop.time() - start) * 1000),
            )
        finally:
            try:
                adapter.cleanup()
            except Exception:
                pass

    async def execute_group(self, group: ParallelTaskGroup) -> GroupResult:
        """Run parallel tasks concurrently. One failure does not cancel siblings."""
        engagement_id = getattr(group.tasks[0], "engagement_id", "") if group.tasks else ""
        self._publish(Event(
            type=PARALLEL_GROUP_STARTED, engagement_id=engagement_id,
            publisher="execution_engine",
            payload={"group_id": group.id, "task_count": len(group.tasks)},
        ))
        results = await asyncio.gather(
            *[self.execute_task(t) for t in group.tasks],
            return_exceptions=True,
        )
        task_results = [
            r if isinstance(r, TaskResult)
            else TaskResult(task_id="unknown", status="tool_error", error=str(r))
            for r in results
        ]
        merged = self._merge(task_results, group.merge_strategy)
        self._publish(Event(
            type=PARALLEL_GROUP_COMPLETE, engagement_id=engagement_id,
            publisher="execution_engine",
            payload={"group_id": group.id, "finding_count": len(merged)},
        ))
        if group.then:
            group.then.options["input"] = merged
            await self.execute_task(group.then)
        return GroupResult(group_id=group.id, findings=merged, results=task_results)

    def _merge(self, results: list[TaskResult], strategy: str) -> list:
        findings = []
        for r in results:
            if r.findings:
                findings.extend(r.findings)
        if strategy == "union_dedup":
            seen: set = set()
            deduped = []
            for f in findings:
                f_type = getattr(f, "type", "") or ""
                f_target = getattr(f, "target", "") or ""
                f_val = getattr(f, "title", "") or ""
                key = (f_type, f_target, f_val)
                if key not in seen:
                    seen.add(key)
                    deduped.append(f)
            return deduped
        return findings

    def _publish(self, event: Event) -> None:
        if self._bus:
            self._bus.publish(event)
