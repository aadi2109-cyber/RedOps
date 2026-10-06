"""Drains the findings queue through the investigator.

Each queued finding is investigated once per run. Exploit steps are held
unless the operator approved that exact (finding, step) pair. Execution is
injected as `execute(step, finding) -> StepResult`, so the driver does not
depend on how capabilities are run.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from redops.core.finding_queue import FindingQueue
from redops.core.investigator import InvestigationResult, Step, StepResult, investigate

DEFAULT_MAX_FINDINGS = 50


@dataclass
class DrainReport:
    investigated: list[str] = field(default_factory=list)
    verified: list[str] = field(default_factory=list)
    blocked: list[str] = field(default_factory=list)
    pending: list[tuple[str, str]] = field(default_factory=list)  # (finding_id, step_name)
    results: list[InvestigationResult] = field(default_factory=list)


class InvestigationDriver:
    def __init__(
        self,
        findings: list[dict],
        execute: Callable[[Step, dict], Awaitable[StepResult]],
        *,
        max_findings: int = DEFAULT_MAX_FINDINGS,
    ) -> None:
        self._findings = {str(f.get("finding_id", "")): f for f in findings}
        self._execute = execute
        self._max_findings = max_findings
        self._approved: set[tuple[str, str]] = set()

    def approve(self, finding_id: str, step_name: str) -> None:
        """Operator approval for one exploit step on one finding."""
        self._approved.add((finding_id, step_name))

    def _queue(self) -> FindingQueue:
        q = FindingQueue()
        for fid, f in self._findings.items():
            if not fid:
                continue
            confidence = f.get("trust_score", f.get("llm_confidence", 0.5))
            q.push(fid, str(f.get("severity", "info")), float(confidence or 0.0),
                   str(f.get("type", "")), f.get("evidence") or {},
                   status=str(f.get("state", "observed")))
        return q

    async def drain(self) -> DrainReport:
        report = DrainReport()
        queue = self._queue()
        while len(report.investigated) < self._max_findings:
            popped = queue.pop()
            if popped is None:
                break
            fid, _score = popped
            finding = self._findings[fid]
            report.investigated.append(fid)

            def run_step(step: Step, _f: dict = finding) -> Awaitable[StepResult]:
                return self._execute(step, _f)

            result = await investigate(
                finding, run_step,
                approved=lambda step, _fid=fid: (_fid, step.name) in self._approved,
            )
            if result.new_status == "verified":
                report.verified.append(fid)
            elif result.new_status == "blocked":
                report.blocked.append(fid)
            report.pending.extend((fid, s.name) for s in result.pending_approvals)
            report.results.append(result)
        return report
