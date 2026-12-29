from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from dataclasses import dataclass, field
from uuid import uuid4
import logging

from redops.adapters.results import (
    AdapterError, AdapterOutcome, AdapterResult, ErrorKind, OperationReport,
    classify_outcome,
)
from redops.core.capability_registry import get_capability
from redops.core.events import (
    Event,
    FINDING_CREATED,
    AUDIT_DEGRADED,
    AUDIT_RECOVERED,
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
    OPERATOR_ABORTED,
)
from redops.core.operator_input import ABORT, IMPORT_HAR, SKIP, WAIT, OperatorInputRequired
from redops.core.opsec import get_policy
from redops.core.policy import GATED_PHASES, PolicyDecision, PolicyEngine
from redops.core.task_contract import TaskContractError, validate_task
from redops.core.scope_aware_http import ScopedHttpClient
from redops.core.scope_gate import ScopeViolation
from redops.kernel.ledger import AuditUnavailable
from redops.kernel.redaction import redact, redact_string
from redops.core.supervision import (
    AdapterCancelled, AdapterTimeout, CancelToken, TaskState,
)


logger = logging.getLogger(__name__)


# Capabilities that read the operator's capture (and so can stop to ask about it).
CAPTURE_READING_CAPABILITIES = frozenset({"http_traffic_analysis", "client_asset_analysis"})

class InvalidFinding(ValueError):
    pass


# Statuses that *may* be retried. Whether a given result IS retried is decided by
# its structured errors (see adapters/results.py): only a FAILED outcome whose
# errors are all transient (network, tool exit) gets a second attempt.
RETRYABLE     = {"tool_error", "parse_error"}
NON_RETRYABLE = {
    "partial", "audit_blocked",
    "scope_blocked", "timeout", "cancelled", "zero_results", "opsec_blocked",
    "prereq_blocked", "gate_blocked", "runbook_excluded", "phase_excluded",
    "capability_unavailable", "awaiting_operator", "operator_skipped", "operator_unavailable",
}


@dataclass
class TaskResult:
    task_id: str
    status: str   # success|zero_results|scope_blocked|timeout|cancelled|tool_error|parse_error|capability_unavailable|opsec_blocked
    findings: list = field(default_factory=list)
    raw_output: dict = field(default_factory=dict)
    duration_ms: int = 0
    error: str | None = None
    # False only when a timed-out/cancelled worker did not stop within the grace
    # period and was marked orphaned; it may still be running.
    worker_stopped: bool = True
    # Typed outcome contract (None for results that never reached an adapter:
    # scope/policy/opsec blocks, unavailable capability).
    result: AdapterResult | None = None
    # Set when the adapter stopped to ask the operator (status "awaiting_operator").
    # The engine asks through core.operator_input before the task returns.
    operator_request: OperatorInputRequired | None = None

    @property
    def outcome(self) -> AdapterOutcome | None:
        return self.result.outcome if self.result else None

    @property
    def retryable(self) -> bool:
        return (
            self.status in RETRYABLE and self.result is not None
            and self.result.outcome is AdapterOutcome.FAILED and self.result.retryable
        )


@dataclass
class _ActiveRun:
    token: CancelToken
    loop: asyncio.AbstractEventLoop
    cancel_event: asyncio.Event
    future: "asyncio.Future | None" = None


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
        stop_grace: float = 10.0, retry_delay: float = 5.0,
        audit_fail_closed_phases=None, evidence_store=None, replay_log=None,
        operator_input=None,
    ) -> None:
        self._scope_gate = scope_gate
        self._registry   = plugin_registry
        self._bus        = event_bus
        self._runbook    = runbook
        self._gatekeeper = gatekeeper
        self._ledger     = ledger
        # core.operator_input.OperatorInputBroker: where an adapter's question goes.
        # Without one a question cannot be answered and the task ends operator_unavailable.
        self._operator_input = operator_input
        # Seconds a timed-out/cancelled adapter gets to stop before it is
        # reported as orphaned instead of stopped.
        self.stop_grace = stop_grace
        self.retry_delay = retry_delay
        self._runs: dict[str, _ActiveRun] = {}
        # HAR file the operator imported for an engagement, so the other capture-reading
        # capabilities of the same engagement use it instead of asking the same question.
        self._imported_capture: dict[str, str] = {}
        self._task_states: dict[str, TaskState] = {}
        self._orphans: set[str] = set()
        self._closed = False
        self._coverage: dict[str, list[dict]] = {}
        # Provenance persistence (evidence + replay). A failure here is never
        # silent: it is counted, logged, written to the ledger, published as
        # AUDIT_DEGRADED and shown in audit_health(). Because the operation has
        # already run it cannot be undone, so the policy is: degraded for normal
        # work, and privileged (audit-required) work refuses to start while the
        # provenance store is known to be failing.
        self._evidence = evidence_store
        self._replay = replay_log
        self._provenance_failures = 0
        self._provenance_last_error = ""
        # Audit policy. With a ledger configured, a task in one of these phases
        # (plus any phase the runbook gates) does not start unless its
        # `operation_started` record was durably written first: privileged work
        # is never unaudited. Other tasks continue when the ledger is down, but
        # the engine reports audit as degraded (events, audit_health(), report).
        # With no ledger at all, audit is "disabled" and nothing is enforced.
        self._audit_fail_closed = frozenset(
            audit_fail_closed_phases if audit_fail_closed_phases is not None else GATED_PHASES
        )
        if ledger is not None and hasattr(ledger, "set_health_listener"):
            ledger.set_health_listener(self._on_audit_health)
        # The single Policy Enforcement Point. Both the Planner (graph-walk) and
        # CyberAgent (LLM tool-calling) paths reach subprocesses only through here.
        self._policy = policy or PolicyEngine(
            scope_gate=scope_gate,
            runbook=runbook,
            memory_manager=memory_manager,
            gatekeeper=gatekeeper,
        )

    # ── lifecycle & cancellation ─────────────────────────────────────────────

    def task_state(self, task_id: str) -> TaskState | None:
        return self._task_states.get(task_id)

    def task_states(self) -> dict[str, TaskState]:
        return dict(self._task_states)

    def orphaned_task_ids(self) -> set[str]:
        """Tasks whose worker did not stop after cancel/timeout and may still be running."""
        return set(self._orphans)

    def cancel_task(self, task_id: str, reason: str = "user") -> bool:
        """Ask a running task to stop. Idempotent and safe to call from any thread.

        Returns True if the task is (still) running. The task is only reported
        cancelled once its worker has actually stopped (or is marked orphaned).
        """
        run = self._runs.get(task_id)
        if run is None:
            return False
        if run.token.cancel(reason):
            self._set_state(task_id, TaskState.CANCELLING)
            run.loop.call_soon_threadsafe(run.cancel_event.set)
        return True

    def cancel_all(self, reason: str = "user") -> int:
        return sum(1 for task_id in list(self._runs) if self.cancel_task(task_id, reason))

    async def shutdown(self, reason: str = "shutdown") -> bool:
        """Stop accepting tasks, cancel everything running and wait for it to stop.

        Idempotent. Returns True if no orphaned workers remain.
        """
        self._closed = True
        futures = []
        for task_id, run in list(self._runs.items()):
            self.cancel_task(task_id, reason)
            if run.future is not None:
                futures.append(run.future)
        if futures:
            await asyncio.wait(futures, timeout=self.stop_grace)
        return not self._orphans

    def coverage(self, engagement_id: str) -> list[dict]:
        """One record per adapter run for the engagement: capability, tool, target,
        status and the typed AdapterResult as a dict. Includes partial/failed runs."""
        return list(self._coverage.get(engagement_id, []))

    def incomplete_coverage(self, engagement_id: str) -> list[dict]:
        """Runs whose coverage was NOT complete (partial, failed, timed out, cancelled)."""
        return [c for c in self.coverage(engagement_id) if not c["result"]["complete"]]

    def _set_state(self, task_id: str, state: TaskState) -> None:
        self._task_states[task_id] = state

    @staticmethod
    def _terminal_state(status: str) -> TaskState:
        if status in ("success", "zero_results", "partial"):
            return TaskState.COMPLETED  # finished running; "partial" is in the result, not the state
        if status == "timeout":
            return TaskState.TIMED_OUT
        if status in ("cancelled", "operator_skipped"):
            return TaskState.CANCELLED
        return TaskState.FAILED

    async def execute_task(self, task) -> TaskResult:
        self._set_state(task.id, TaskState.QUEUED)
        if self._closed:
            self._set_state(task.id, TaskState.CANCELLED)
            return TaskResult(task_id=task.id, status="cancelled",
                              error="execution engine is shut down")
        result = await self._execute_task(task)
        if task.id not in self._orphans:
            self._set_state(task.id, self._terminal_state(result.status))
        return result

    async def _execute_task(self, task) -> TaskResult:
        engagement_id = getattr(task, "engagement_id", "") or ""
        imported = self._imported_capture.get(engagement_id)
        if (imported and task.capability in CAPTURE_READING_CAPABILITIES
                and isinstance(task.options, dict) and not task.options.get("har_path")):
            task.options["har_path"] = imported
        self._publish(Event(
            type=TASK_STARTED,
            engagement_id=engagement_id,
            publisher="execution_engine",
            payload={"task_id": task.id, "capability": task.capability, "target": task.target},
        ))

        # 0. Task contract — shape only (known capability, matching phase, sane
        # target/options, no authority keys). Authorization is decided below.
        try:
            validate_task(task)
        except TaskContractError as exc:
            reason = f"invalid task: {exc}"
            self._publish(Event(
                type=TASK_FAILED, engagement_id=engagement_id,
                publisher="execution_engine",
                payload=self._task_payload(task, "invalid_task", reason,
                                           authority_attempt=exc.authority),
            ))
            return TaskResult(task_id=task.id, status="invalid_task", error=reason)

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
                payload=self._task_payload(task, "scope_blocked", str(exc)),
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
        pinned = getattr(task, "tool_id", None)
        adapter = (self._registry.resolve(task.capability, target_type, opsec, tool_id=pinned)
                   if pinned else self._registry.resolve(task.capability, target_type, opsec))
        if adapter is None:
            self._publish(Event(
                type=CAPABILITY_UNAVAILABLE, engagement_id=engagement_id,
                publisher="execution_engine",
                payload={"capability": task.capability, "opsec_level": opsec_level},
            ))
            result = TaskResult(
                task_id=task.id, status="capability_unavailable",
                error=(f"No tool available for capability={task.capability}"
                       + (f" with tool={pinned}" if pinned else "")),
            )
            self._publish(Event(
                type=TASK_FAILED, engagement_id=engagement_id,
                publisher="execution_engine",
                payload=self._task_payload(task, "capability_unavailable", result.error or ""),
            ))
            return result

        # 3. Attach opsec to adapter
        adapter.opsec_policy = opsec

        # 4. Run with retry on retryable failures
        result = await self._run_with_retry(adapter, task, engagement_id)
        # 5. The adapter needs the operator (e.g. the proxy capture is silent): ask, wait
        # for this task only, and act on the answer.
        result = await self._resolve_operator_input(adapter, task, engagement_id, result)
        self._publish(Event(
            type=TASK_COMPLETED if result.status in ("success", "zero_results", "partial") else TASK_FAILED,
            engagement_id=engagement_id,
            publisher="execution_engine",
            payload=self._task_payload(task, result.status, result.error or "", result,
                                       audit_degraded=self.audit_degraded()),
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

    @property
    def scope_gate(self):
        """The engagement's scope gate (read-only use: callers ask it, never change it)."""
        return self._scope_gate

    def audit(self, event: str, **fields) -> bool:
        """Write a caller-supplied audit record (e.g. a host-fan-out decision). Same
        guarantees as the engine's own records: a failure flips audit health to degraded."""
        return self._ledger_emit(event, **fields)

    def _ledger_emit(self, event: str, operation_id: str | None = None, **fields) -> bool:
        """Write an audit record. True if it is durably in the ledger (or audit is
        disabled); False if the ledger is unavailable. A failure is never
        swallowed: it flips audit health to degraded, which is surfaced to
        operators, and callers that need the record check the return value."""
        if self._ledger is None:
            return True
        try:
            self._ledger.emit(event, operation_id=operation_id, **fields)
        except AuditUnavailable as exc:
            logger.error("Audit record %r was not written: %s", event, exc)
            return False
        return True

    def audit_health(self) -> dict:
        """Audit state for operators: ok | degraded | disabled, plus counters."""
        if self._ledger is None:
            health = {"state": "disabled", "failed_writes": 0, "buffered": 0, "dropped": 0,
                      "last_error": "", "degraded_since": "", "last_seq": 0, "warnings": []}
        else:
            health = self._ledger.health().to_dict()
        health["provenance_failures"] = self._provenance_failures
        if self._provenance_failures:
            health["state"] = "degraded"
            health["last_error"] = health.get("last_error") or self._provenance_last_error
            health["warnings"] = list(health.get("warnings") or []) + [
                f"{self._provenance_failures} evidence/replay write(s) failed: "
                f"{self._provenance_last_error}"]
        return health

    def audit_degraded(self) -> bool:
        return self.audit_health()["state"] == "degraded"

    def _on_audit_health(self, health) -> None:
        self._publish(Event(
            type=AUDIT_DEGRADED if health.state == "degraded" else AUDIT_RECOVERED,
            engagement_id="", publisher="audit_ledger", payload=health.to_dict(),
        ))

    @staticmethod
    def _task_payload(task, status: str, reason: str = "", result=None, **extra) -> dict:
        """The one payload shape for task lifecycle events (CLI, TUI and ledger consumers
        all read these keys): task_id, capability, target, status, outcome, reason,
        finding_count, attempted, failed, complete."""
        ar = getattr(result, "result", None)
        payload = {
            "task_id": task.id, "capability": getattr(task, "capability", ""),
            "target": getattr(task, "target", ""), "status": status, "reason": reason,
            "outcome": ar.outcome.value if ar else None,
            "finding_count": len(getattr(result, "findings", []) or []),
            "attempted": ar.attempted if ar else None,
            "failed": ar.failed if ar else None,
            "complete": ar.complete if ar else None,
        }
        payload.update(extra)
        return payload

    # ── evidence & replay provenance ─────────────────────────────────────────

    _RAW_CAP = 64 * 1024      # raw tool output kept per operation (stored once)
    _SNIPPET_CAP = 8 * 1024   # structured evidence kept per finding

    def _provenance_failed(self, what: str, op_id: str, engagement_id: str, exc: Exception) -> None:
        self._provenance_failures += 1
        self._provenance_last_error = f"{what}: {type(exc).__name__}: {exc}"
        logger.error("Provenance write failed (%s) for operation %s: %s", what, op_id, exc)
        self._ledger_emit("provenance_persist_failed", op_id, engagement_id=engagement_id,
                          what=what, error=f"{type(exc).__name__}: {exc}")
        self._publish(Event(
            type=AUDIT_DEGRADED, engagement_id=engagement_id, publisher="execution_engine",
            payload={"component": "evidence", "what": what,
                     "provenance_failures": self._provenance_failures,
                     "last_error": self._provenance_last_error},
        ))

    def _attach_provenance(self, task, adapter, op_id: str, engagement_id: str, exec_target: str,
                           findings: list, raw_out: str) -> list[str]:
        """Redact each finding, store its evidence and stamp it with the operation id,
        capability, evidence id and integrity hash. Returns the evidence ids written.

        Runs before FINDING_CREATED is published so every store that persists the
        finding (facts, reports, lifecycle) sees the redacted, stamped version.
        """
        evidence_ids: list[str] = []
        capability = task.capability
        tool = getattr(adapter, "name", "")
        raw_ref = ""
        if self._evidence is not None:
            try:
                from redops.kernel.evidence import OPERATION_FACT_PREFIX, Evidence
                text = raw_out if isinstance(raw_out, str) else str(raw_out or "")
                cut = len(text) > self._RAW_CAP
                op_ev = Evidence(
                    fact_id=f"{OPERATION_FACT_PREFIX}{op_id}", tool_name=tool, operation_id=op_id,
                    engagement_id=engagement_id, capability=capability,
                    tool_command=f"{tool} {exec_target}",
                    response_raw=text[:self._RAW_CAP],
                    extra={"kind": "operation_output", "truncated": cut, "bytes": len(text),
                           "options": self._redact(task.options)},
                )
                raw_ref = self._evidence.attach(op_ev)
                evidence_ids.append(raw_ref)
            except Exception as exc:
                self._provenance_failed("operation_output", op_id, engagement_id, exc)
        for f in findings:
            is_dict = isinstance(f, dict)
            get = (lambda k, d=None: f.get(k, d)) if is_dict else (lambda k, d=None: getattr(f, k, d))

            def put(k, v, f=f, is_dict=is_dict):
                if is_dict:
                    f[k] = v
                else:
                    setattr(f, k, v)
            ev = get("evidence")
            if isinstance(ev, dict):
                put("evidence", redact(ev))
            txt = get("evidence_text")
            if isinstance(txt, str) and txt:
                put("evidence_text", redact_string(txt))
            put("operation_id", op_id)
            put("source_capability", capability)
            fid = str(get("finding_id") or get("id") or "")
            if self._evidence is None or not fid:
                continue
            try:
                import json as _json
                from redops.kernel.evidence import Evidence
                stored = Evidence(
                    fact_id=fid, tool_name=tool, operation_id=op_id,
                    engagement_id=engagement_id, capability=capability,
                    tool_command=f"{tool} {exec_target}",
                    response_snippet=_json.dumps(get("evidence") or {}, default=str)[:self._SNIPPET_CAP],
                    extra={"kind": "finding_evidence", "raw_ref": raw_ref},
                )
                eid = self._evidence.attach(stored)
                evidence_ids.append(eid)
                put("evidence_id", eid)
                put("evidence_hash", stored.sha256)
            except Exception as exc:
                self._provenance_failed("finding_evidence", op_id, engagement_id, exc)
        return evidence_ids

    def _record_replay(self, task, adapter, op_id: str, engagement_id: str, exec_target: str,
                       result, fact_ids: list, started_ts: str) -> None:
        if self._replay is None:
            return
        try:
            from redops.kernel.replay import OperationRecord
            self._replay.record(OperationRecord(
                engagement_id=engagement_id, capability_id=task.capability,
                tool=getattr(adapter, "name", ""), target=exec_target,
                options=self._redact(task.options), status=result.status,
                operation_id=op_id, fact_ids=[str(i) for i in fact_ids],
                duration_ms=result.duration_ms, timestamp=started_ts,
            ))
        except Exception as exc:
            self._provenance_failed("replay", op_id, engagement_id, exc)

    def timeline(self, engagement_id: str) -> list[dict]:
        """Ordered operation timeline: each operation with its findings and evidence
        (and whether each evidence record still matches its integrity hash)."""
        if self._replay is None:
            return []
        from redops.kernel.provenance import build_timeline
        return build_timeline(self._replay, self._evidence, engagement_id)

    def provenance_summary(self, engagement_id: str) -> dict:
        ops = self._replay.get_sequence(engagement_id) if self._replay is not None else []
        evidence = self._evidence.for_engagement(engagement_id) if self._evidence is not None else []
        bad = self._evidence.verify_engagement(engagement_id) if self._evidence is not None else []
        return {"operations": len(ops), "evidence_records": len(evidence),
                "integrity_failures": bad, "persist_failures": self._provenance_failures}

    def _audit_required(self, task) -> bool:
        """True if this task must not run unless its start was durably audited."""
        try:
            phase = get_capability(task.capability).phase
        except KeyError:
            return True  # unknown capability: be conservative
        return phase in self._audit_fail_closed | set(getattr(self._runbook, "gates", None) or [])

    @staticmethod
    def _redact(options) -> dict:
        """Options as written to the audit trail: secrets removed at any depth."""
        return redact(options) if isinstance(options, dict) else {}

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
            self._ledger_emit(
                "gate_decision", engagement_id=engagement_id,
                gate=getattr(task, "phase", ""), task_id=task.id, capability=task.capability,
                status="approved" if decision.allowed else "not_approved",
            )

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
            payload=self._task_payload(task, decision.code, decision.reason),
        ))
        return TaskResult(task_id=task.id, status=decision.code, error=decision.reason)

    async def _run_with_retry(self, adapter, task, engagement_id: str) -> TaskResult:
        for attempt in range(2):
            result = await self._run_once(adapter, task, engagement_id)
            if not result.retryable or attempt == 1 or self._closed:
                break
            await asyncio.sleep(self.retry_delay)
        return result

    async def _resolve_operator_input(self, adapter, task, engagement_id: str,
                                      result: TaskResult) -> TaskResult:
        """Ask the operator for every ``awaiting_operator`` result until the task has a final
        result. Only the operator ends the loop (or an engagement abort / engine shutdown):
        a silent capture is never skipped on the engine's own decision."""
        while result.status == "awaiting_operator" and result.operator_request is not None:
            request = result.operator_request
            if self._operator_input is None:
                return TaskResult(task_id=task.id, status="operator_unavailable",
                                  error=f"{request.detail} (no operator channel to ask)")
            question = self._operator_input.ask(
                engagement_id, request, task_id=task.id, capability=task.capability,
                target=task.target)
            self._set_state(task.id, TaskState.AWAITING_OPERATOR)
            answer = question.answer or await self._operator_input.wait(
                question.id, stop=lambda: self._closed)
            if answer is None:
                return TaskResult(task_id=task.id, status="cancelled",
                                  error="stopped while waiting for the operator")
            if answer.choice == SKIP:
                return TaskResult(task_id=task.id, status="operator_skipped",
                                  error=f"skipped by {answer.actor}: {request.detail}")
            if answer.choice == ABORT:
                reason = f"aborted by {answer.actor} at: {request.detail}"
                if not answer.automatic:
                    self._publish(Event(type=OPERATOR_ABORTED, engagement_id=engagement_id,
                                        publisher="execution_engine",
                                        payload={"reason": reason, "actor": answer.actor,
                                                 "question_id": answer.question_id}))
                    self.cancel_all("operator abort")
                return TaskResult(task_id=task.id, status="cancelled", error=reason)
            if answer.choice == IMPORT_HAR:
                # Already confined to the capture directory by the broker.
                if not isinstance(task.options, dict):
                    task.options = {}
                task.options["har_path"] = answer.value
                self._imported_capture[engagement_id] = answer.value
            elif answer.choice != WAIT:
                return TaskResult(task_id=task.id, status="operator_unavailable",
                                  error=f"unsupported answer {answer.choice!r}")
            if self._closed:
                return TaskResult(task_id=task.id, status="cancelled",
                                  error="execution engine is shut down")
            result = await self._run_with_retry(adapter, task, engagement_id)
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
        evidence_ids: list = []
        started_ts = datetime.now(timezone.utc).isoformat()
        required = self._audit_required(task)
        started = self._ledger_emit(
            "operation_started", op_id, engagement_id=engagement_id, task_id=task.id,
            capability=task.capability, tool=getattr(adapter, "name", ""), target=exec_target,
            options=self._redact(task.options), rationale=getattr(task, "rationale", ""),
            audit_required=required,
        )
        if required and not started:
            reason = (f"{task.capability} is a privileged operation and the audit ledger is "
                      "unavailable; refusing to run it unaudited")
            self._publish(Event(
                type=POLICY_BLOCKED, engagement_id=engagement_id, publisher="execution_engine",
                payload={"task_id": task.id, "capability": task.capability,
                         "code": "audit_blocked", "reason": reason},
            ))
            return TaskResult(task_id=task.id, status="audit_blocked", error=reason)
        if required and self._provenance_failures:
            reason = (f"{task.capability} is a privileged operation and evidence/replay "
                      f"persistence is failing ({self._provenance_last_error}); "
                      "refusing to run it without provenance")
            self._publish(Event(
                type=POLICY_BLOCKED, engagement_id=engagement_id, publisher="execution_engine",
                payload={"task_id": task.id, "capability": task.capability,
                         "code": "audit_blocked", "reason": reason},
            ))
            return TaskResult(task_id=task.id, status="audit_blocked", error=reason)
        http_client = self._attach_http_client(adapter)
        # One token per run: the engine sets it on timeout/cancel/shutdown, the
        # adapter, its subprocesses and its HTTP client observe it.
        token = CancelToken(timeout=adapter.timeout_seconds)
        adapter.cancel_token = token
        adapter.engagement_id = engagement_id
        report = adapter.reset_report() if hasattr(adapter, "reset_report") else OperationReport()
        if http_client is not None:
            http_client.cancel_token = token
        run = _ActiveRun(token=token, loop=loop, cancel_event=asyncio.Event())
        self._runs[task.id] = run
        self._set_state(task.id, TaskState.RUNNING)
        worker_stopped = True
        try:
            adapter.prepare()
            self._publish(Event(
                type=TOOL_STARTED, engagement_id=engagement_id,
                publisher="execution_engine",
                payload={"tool": adapter.name, "target": exec_target},
            ))

            future = loop.run_in_executor(None, adapter.execute, exec_target, task.options)
            run.future = future
            cancel_waiter = asyncio.ensure_future(run.cancel_event.wait())
            try:
                done, _ = await asyncio.wait(
                    {future, cancel_waiter}, timeout=adapter.timeout_seconds,
                    return_when=asyncio.FIRST_COMPLETED,
                )
            except asyncio.CancelledError:
                # The surrounding task was cancelled (Ctrl-C, shutdown): stop the
                # worker before letting the cancellation propagate.
                token.cancel("shutdown")
                self._set_state(task.id, TaskState.CANCELLING)
                worker_stopped = await self._wait_worker_stopped(future, task, adapter)
                raise
            finally:
                cancel_waiter.cancel()
            if future not in done:
                # Timed out or cancelled by request. Tell the worker to stop and
                # wait for it; "stopped" means the worker actually returned.
                token.cancel("timeout")  # no-op if a user cancel got there first
                self._set_state(task.id, TaskState.CANCELLING)
                worker_stopped = await self._wait_worker_stopped(future, task, adapter)
                token.raise_if_stopped()
            proc = future.result()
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
            # Redact, store evidence and stamp provenance before anything persists a finding.
            evidence_ids = self._attach_provenance(
                task, adapter, op_id, engagement_id, exec_target, findings, raw_out)
            for f in findings:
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
                payload={"tool": adapter.name, "finding_count": len(findings),
                         "operations_attempted": report.attempted,
                         "operations_failed": report.failed},
            ))
            duration_ms = int((loop.time() - start) * 1000)
            outcome = classify_outcome(report, len(findings))
            adapter_result = self._adapter_result(outcome, report, op_id, fact_ids, len(findings))
            if outcome is AdapterOutcome.SUCCESS:
                status = "success" if findings else "zero_results"
            elif outcome is AdapterOutcome.PARTIAL:
                status = "partial"
            else:
                status = "tool_error"
            result = TaskResult(
                task_id=task.id, status=status, findings=findings,
                raw_output={"stdout": raw_out, "stderr": raw_err},
                duration_ms=duration_ms, result=adapter_result,
                error=None if outcome is AdapterOutcome.SUCCESS else self._summarize(adapter_result),
            )

        except OperatorInputRequired as exc:
            # Not a failure: the adapter needs a decision. No coverage record is kept for
            # this attempt; the ledger still records it (status awaiting_operator).
            result = TaskResult(
                task_id=task.id, status="awaiting_operator", error=exc.detail,
                duration_ms=int((loop.time() - start) * 1000), worker_stopped=worker_stopped,
                operator_request=exc,
            )
        except AdapterTimeout:
            result = self._failure_result(
                task, "timeout", AdapterOutcome.TIMED_OUT, report, op_id,
                ErrorKind.TIMEOUT, f"{adapter.name} exceeded {adapter.timeout_seconds}s",
                loop, start, worker_stopped,
            )
        except AdapterCancelled as exc:
            result = self._failure_result(
                task, "cancelled", AdapterOutcome.CANCELLED, report, op_id,
                ErrorKind.CANCELLED, f"{adapter.name} cancelled: {exc}",
                loop, start, worker_stopped,
            )
        except InvalidFinding as exc:
            result = self._failure_result(
                task, "parse_error", AdapterOutcome.FAILED, report, op_id,
                ErrorKind.PARSE, str(exc), loop, start, worker_stopped,
            )
        except FileNotFoundError as exc:
            # Recorded by ToolAdapter.run_command when it knows the binary; this
            # also covers adapters that start tools another way.
            if not any(e.kind is ErrorKind.TOOL_MISSING for e in report.errors):
                report.record_failure(ErrorKind.TOOL_MISSING, f"required file or tool not found: {exc.filename or exc}")
            self._publish_tool_failed(adapter, exc)
            result = self._failure_result(
                task, "tool_error", AdapterOutcome.FAILED, report, op_id,
                None, "", loop, start, worker_stopped,
            )
        except OSError as exc:
            # Network/IO failure from an adapter that did not record it itself.
            self._publish_tool_failed(adapter, exc)
            result = self._failure_result(
                task, "tool_error", AdapterOutcome.FAILED, report, op_id,
                ErrorKind.NETWORK, f"{type(exc).__name__}: {exc}", loop, start, worker_stopped,
            )
        except Exception as exc:
            # Not an expected failure: a bug in an adapter or the engine. Report
            # it as FAILED/INTERNAL (never retried, never a clean empty result)
            # and make it loud.
            logger.exception("Unexpected error in adapter %s", getattr(adapter, "name", "?"))
            self._publish_tool_failed(adapter, exc)
            result = self._failure_result(
                task, "tool_error", AdapterOutcome.FAILED, report, op_id,
                ErrorKind.INTERNAL, f"unexpected {type(exc).__name__}: {exc}", loop, start, worker_stopped,
            )
        finally:
            self._runs.pop(task.id, None)
            if worker_stopped:
                self._cleanup_adapter(adapter)
            # else: the worker may still be using its temp files; cleanup runs
            # when it finally returns (see _wait_worker_stopped).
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
            error=result.error or "", worker_stopped=result.worker_stopped,
            outcome=result.outcome.value if result.outcome else "",
            attempted=result.result.attempted if result.result else 0,
            failed=result.result.failed if result.result else 0,
            skipped=result.result.skipped if result.result else 0,
        )
        self._record_replay(task, adapter, op_id, engagement_id, exec_target, result,
                            fact_ids, started_ts)
        if result.result is not None:
            self._coverage.setdefault(engagement_id, []).append({
                "task_id": task.id, "capability": task.capability,
                "tool": getattr(adapter, "name", ""), "target": exec_target,
                "status": result.status, "result": result.result.to_dict(),
            })
        self._ledger_emit(
            "evidence_linked", operation_id=op_id, engagement_id=engagement_id,
            fact_ids=fact_ids, evidence_ids=evidence_ids, tool=getattr(adapter, "name", ""),
        )
        return result

    @staticmethod
    def _adapter_result(outcome, report: OperationReport, op_id: str, fact_ids: list, finding_count: int) -> AdapterResult:
        return AdapterResult(
            outcome=outcome, attempted=report.attempted, completed=report.completed,
            failed=report.failed, skipped=report.skipped, finding_count=finding_count,
            warnings=tuple(report.warnings), errors=tuple(report.errors),
            errors_truncated=report.errors_truncated, operation_id=op_id,
            finding_ids=tuple(str(i) for i in fact_ids),
        )

    def _failure_result(self, task, status, outcome, report, op_id, kind, message,
                        loop, start, worker_stopped) -> TaskResult:
        if kind is not None:
            report._add_error(AdapterError(kind, message))
        adapter_result = self._adapter_result(outcome, report, op_id, [], 0)
        return TaskResult(
            task_id=task.id, status=status, findings=[],
            error=message or self._summarize(adapter_result),
            duration_ms=int((loop.time() - start) * 1000),
            worker_stopped=worker_stopped, result=adapter_result,
        )

    @staticmethod
    def _summarize(result: AdapterResult) -> str:
        head = f"{result.outcome.value}: {result.completed}/{result.attempted} operations completed"
        if result.failed:
            head += f", {result.failed} failed"
        if result.skipped:
            head += f", {result.skipped} skipped by policy"
        if result.errors:
            head += f" (first error: {result.errors[0].message})"
        return head

    def _publish_tool_failed(self, adapter, exc: Exception) -> None:
        self._publish(Event(
            type=TOOL_FAILED, engagement_id="", publisher="execution_engine",
            payload={"tool": getattr(adapter, "name", "unknown"), "error": str(exc)},
        ))

    @staticmethod
    def _cleanup_adapter(adapter) -> None:
        try:
            adapter.cleanup()
        except Exception:
            pass

    async def _wait_worker_stopped(self, future, task, adapter) -> bool:
        """Wait up to stop_grace for the adapter worker to return.

        True: it stopped. False: it is marked orphaned (it may still be running);
        its cleanup and final state are deferred until it does return.
        """
        done, _ = await asyncio.wait({future}, timeout=self.stop_grace)
        if done:
            if not future.cancelled():
                future.exception()  # consume it: the cancel/timeout is reported instead
            return True
        self._orphans.add(task.id)
        self._ledger_emit(
            "worker_orphaned", engagement_id=getattr(task, "engagement_id", "") or "",
            task_id=task.id, tool=getattr(adapter, "name", ""),
            reason="adapter did not stop within the grace period",
        )
        self._publish(Event(
            type=TOOL_FAILED, engagement_id=getattr(task, "engagement_id", "") or "",
            publisher="execution_engine",
            payload={"tool": getattr(adapter, "name", "unknown"), "task_id": task.id,
                     "error": "worker did not stop; marked orphaned", "orphaned": True},
        ))

        def _finished(fut, task_id=task.id) -> None:
            if not fut.cancelled():
                fut.exception()
            self._orphans.discard(task_id)
            self._set_state(task_id, TaskState.CANCELLED)
            self._cleanup_adapter(adapter)

        future.add_done_callback(_finished)
        return False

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
