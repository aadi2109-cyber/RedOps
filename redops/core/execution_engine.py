from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from uuid import uuid4

from redops.core.capability_registry import get_capability
from redops.core.events import (
    Event,
    FINDING_CREATED,
    HTTP_REQUEST_AUTHORIZED,
    GATE_REQUIRED,
    OPTION_SANITIZED,
    PARALLEL_GROUP_COMPLETE,
    PARALLEL_GROUP_STARTED,
    POLICY_BLOCKED,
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
from redops.core.policy import PolicyDecision, PolicyEngine
from redops.core.scope_aware_http import ScopedHttpClient
from redops.core.scope_gate import ScopeViolation


class InvalidFinding(ValueError):
    pass


RETRYABLE     = {"tool_error", "parse_error"}
NON_RETRYABLE = {
    "scope_blocked", "timeout", "zero_results", "opsec_blocked",
    "prereq_blocked", "gate_blocked", "runbook_excluded", "phase_excluded",
    "capability_unavailable",
}

# Option keys whose values must never be written verbatim to the audit ledger.
_REDACT_KEYS = ("api_key", "apikey", "token", "password", "secret", "authorization")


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
    def __init__(
        self, scope_gate, plugin_registry, event_bus, runbook=None,
        memory_manager=None, gatekeeper=None, policy=None, ledger=None,
    ) -> None:
        self._scope_gate = scope_gate
        self._registry   = plugin_registry
        self._bus        = event_bus
        self._runbook    = runbook
        self._gatekeeper = gatekeeper
        self._ledger     = ledger
        # The single Policy Enforcement Point. Both the Planner (graph-walk) and
        # CyberAgent (LLM tool-calling) paths reach subprocesses only through here.
        self._policy = policy or PolicyEngine(
            scope_gate=scope_gate,
            runbook=runbook,
            memory_manager=memory_manager,
            gatekeeper=gatekeeper,
        )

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

        # 1b. Policy enforcement — scope ports, opsec ceiling, prerequisites, gates.
        # Authoritative for BOTH the Planner and CyberAgent paths, regardless of
        # any pre-filtering the caller may (or may not) have done.
        blocked = self._enforce_policy(task, engagement_id)
        if blocked is not None:
            return blocked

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

    def _attach_http_client(self, adapter):
        """Give HTTP-speaking adapters a client that re-checks scope on every request."""
        if not getattr(adapter, "uses_http_client", False):
            return None
        client = ScopedHttpClient(self._scope_gate)
        adapter.http_client = client
        return client

    def _publish_http_decisions(self, client, task, engagement_id: str, op_id: str) -> None:
        """Publish the client's per-request allow/reject decisions from the loop thread.

        URLs are already redacted (no userinfo, no query values) by the client.
        """
        for d in client.drain_decisions():
            if d["decision"] == "rejected":
                self._publish(Event(
                    type=SCOPE_REJECTED, engagement_id=engagement_id,
                    publisher="scope_aware_http",
                    payload={"task_id": task.id, "target": d["url"], "method": d["method"],
                             "reason": d.get("reason", "")},
                ))
                self._ledger_emit(
                    "http_request_rejected", operation_id=op_id, engagement_id=engagement_id,
                    capability=task.capability, method=d["method"], url=d["url"],
                    reason=d.get("reason", ""),
                )
            else:
                self._publish(Event(
                    type=HTTP_REQUEST_AUTHORIZED, engagement_id=engagement_id,
                    publisher="scope_aware_http",
                    payload={"task_id": task.id, "url": d["url"], "method": d["method"],
                             "host": d.get("host"), "port": d.get("port"),
                             "address": d.get("address")},
                ))

    def _ledger_emit(self, event: str, operation_id: str | None = None, **fields) -> None:
        if self._ledger is not None:
            try:
                self._ledger.emit(event, operation_id=operation_id, **fields)
            except Exception:
                pass  # audit logging must never break execution

    @staticmethod
    def _redact(options) -> dict:
        if not isinstance(options, dict):
            return {}
        out = {}
        for k, v in options.items():
            out[k] = "[redacted]" if any(s in str(k).lower() for s in _REDACT_KEYS) else v
        return out

    def _publish_option_notes(self, task, engagement_id: str, notes: list) -> None:
        if notes:
            self._publish(Event(
                type=OPTION_SANITIZED, engagement_id=engagement_id,
                publisher="execution_engine",
                payload={"task_id": task.id, "capability": task.capability, "notes": notes},
            ))
            self._ledger_emit(
                "option_sanitized", engagement_id=engagement_id,
                task_id=task.id, capability=task.capability, notes=notes,
            )

    def _enforce_policy(self, task, engagement_id: str) -> "TaskResult | None":
        """Run the Policy Enforcement Point. Returns a blocking TaskResult, or
        None if the task is cleared to run. Mutates task.options (option
        sanitization + port scoping)."""
        decision = self._policy.evaluate(task, engagement_id)
        self._publish_option_notes(task, engagement_id, decision.notes)

        # A gate-required task is surfaced to the operator. With a synchronous
        # event bus, an inline approval (CLI → OPERATOR_APPROVED → GateKeeper)
        # lands before we re-evaluate, so an approved gate proceeds in one pass.
        if decision.code == "gate_required":
            self._publish(Event(
                type=GATE_REQUIRED, engagement_id=engagement_id,
                publisher="execution_engine",
                payload={
                    "capability": task.capability,
                    "phase": getattr(task, "phase", ""),
                    "reason": decision.reason,
                    "task_id": task.id,
                },
            ))
            self._ledger_emit(
                "gate_decision", engagement_id=engagement_id,
                gate=getattr(task, "phase", ""), status="required",
                capability=task.capability,
            )
            decision = self._policy.evaluate(task, engagement_id)
            if decision.code == "gate_required":
                decision = PolicyDecision(False, "gate_blocked", decision.reason)

        if decision.allowed:
            return None

        self._publish(Event(
            type=POLICY_BLOCKED, engagement_id=engagement_id,
            publisher="execution_engine",
            payload={"task_id": task.id, "capability": task.capability,
                     "code": decision.code, "reason": decision.reason},
        ))
        self._ledger_emit(
            "policy_blocked", engagement_id=engagement_id,
            task_id=task.id, capability=task.capability,
            code=decision.code, reason=decision.reason,
        )
        self._publish(Event(
            type=TASK_FAILED, engagement_id=engagement_id,
            publisher="execution_engine",
            payload={"task_id": task.id, "reason": decision.reason},
        ))
        return TaskResult(task_id=task.id, status=decision.code, error=decision.reason)

    async def _run_with_retry(self, adapter, task, engagement_id: str) -> TaskResult:
        for attempt in range(2):
            result = await self._run_once(adapter, task, engagement_id)
            if result.status not in RETRYABLE or attempt == 1:
                break
            await asyncio.sleep(5)
        return result

    @staticmethod
    def _exec_target(target: str) -> str:
        """URL targets carry scheme/path/port that break bare-host tools (nmap,
        ffuf, form_crawler). Reduce to the host authority; the pipeline
        rediscovers ports/paths. Non-URL targets (domain/ip/cidr) pass through."""
        if isinstance(target, str) and target.startswith(("http://", "https://")):
            from urllib.parse import urlparse
            host = urlparse(target).hostname
            if host:
                return host
        return target

    async def _run_once(self, adapter, task, engagement_id: str) -> TaskResult:
        loop = asyncio.get_event_loop()
        start = loop.time()
        op_id = self._ledger.new_operation_id() if self._ledger is not None else uuid4().hex
        exec_target = self._exec_target(task.target)
        fact_ids: list = []
        http_client = self._attach_http_client(adapter)
        try:
            adapter.prepare()
            self._publish(Event(
                type=TOOL_STARTED, engagement_id=engagement_id,
                publisher="execution_engine",
                payload={"tool": adapter.name, "target": exec_target},
            ))

            proc = await asyncio.wait_for(
                loop.run_in_executor(None, adapter.execute, exec_target, task.options),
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
                if f_id:
                    fact_ids.append(f_id)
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
            result = TaskResult(
                task_id=task.id, status=status, findings=findings,
                raw_output={"stdout": raw_out, "stderr": raw_err},
                duration_ms=duration_ms,
            )

        except asyncio.TimeoutError:
            result = TaskResult(
                task_id=task.id, status="timeout", findings=[],
                error=f"{adapter.name} exceeded {adapter.timeout_seconds}s",
                duration_ms=int((loop.time() - start) * 1000),
            )
        except InvalidFinding as exc:
            result = TaskResult(
                task_id=task.id, status="parse_error", findings=[], error=str(exc),
                duration_ms=int((loop.time() - start) * 1000),
            )
        except Exception as exc:
            self._publish(Event(
                type=TOOL_FAILED, engagement_id=engagement_id,
                publisher="execution_engine",
                payload={"tool": getattr(adapter, "name", "unknown"), "error": str(exc)},
            ))
            result = TaskResult(
                task_id=task.id, status="tool_error", findings=[], error=str(exc),
                duration_ms=int((loop.time() - start) * 1000),
            )
        finally:
            try:
                adapter.cleanup()
            except Exception:
                pass
            if http_client is not None:
                self._publish_http_decisions(http_client, task, engagement_id, op_id)

        # One immutable audit record per tool run, plus a provenance link from
        # the produced facts back to the operation that generated them.
        self._ledger_emit(
            "tool_operation", operation_id=op_id, engagement_id=engagement_id,
            capability=task.capability, tool=getattr(adapter, "name", ""),
            target=exec_target, options=self._redact(task.options),
            status=result.status, finding_count=len(result.findings),
            duration_ms=result.duration_ms, rationale=getattr(task, "rationale", ""),
            error=result.error or "",
        )
        self._ledger_emit(
            "evidence_linked", operation_id=op_id, engagement_id=engagement_id,
            fact_ids=fact_ids, tool=getattr(adapter, "name", ""),
        )
        return result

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
