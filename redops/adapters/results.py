"""
results.py — the typed outcome contract for adapter runs.

An adapter run ends in exactly one ``AdapterOutcome``:

``success``    every operation completed (including "completed with zero findings")
``partial``    some operations completed and some failed: coverage is incomplete
``failed``     nothing useful completed, or the tool itself failed
``timed_out``  stopped because the time budget ran out (ticket 03)
``cancelled``  stopped on request (ticket 03)

While it runs, an adapter records what it attempted in an ``OperationReport``
(via ``self.report``). ExecutionEngine turns that into an ``AdapterResult`` and
the task status. Expected failures (network errors, a tool exiting non-zero) are
recorded as structured ``AdapterError``s; unexpected exceptions are programming
errors and propagate to the execution boundary instead of being swallowed.

Retry classification lives here too so it is one table, not scattered ``except``s:
see ``ErrorKind`` and ``AdapterError.retryable``.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass, field


class AdapterOutcome(str, enum.Enum):
    SUCCESS = "success"
    PARTIAL = "partial"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"


class ErrorKind(str, enum.Enum):
    NETWORK = "network"          # connect/read error, reset, DNS failure: may be transient
    TOOL_EXIT = "tool_exit"      # external tool exited non-zero: may be transient
    TOOL_MISSING = "tool_missing"  # binary not installed: retrying cannot help
    PARSE = "parse"              # output could not be understood: deterministic
    POLICY = "policy"            # scope/authorization refused it: NEVER retry
    TIMEOUT = "timeout"          # budget exhausted
    CANCELLED = "cancelled"
    INTERNAL = "internal"        # unexpected exception, i.e. a bug


# The single retry policy. Authorization/policy failures are never retried.
_RETRYABLE_KINDS = frozenset({ErrorKind.NETWORK, ErrorKind.TOOL_EXIT})


@dataclass(frozen=True)
class AdapterError:
    kind: ErrorKind
    message: str
    target: str = ""  # URL/host/port the operation was for, already redacted

    @property
    def retryable(self) -> bool:
        return self.kind in _RETRYABLE_KINDS

    def to_dict(self) -> dict:
        return {"kind": self.kind.value, "message": self.message,
                "target": self.target, "retryable": self.retryable}


def should_retry(errors: list[AdapterError]) -> bool:
    """Retry only if there is at least one error and every error is transient.

    Any policy/permanent/internal error makes the whole run non-retryable, so a
    mixed failure never gets a second attempt that would repeat the bad part.
    """
    return bool(errors) and all(e.retryable for e in errors)


MAX_RECORDED_ERRORS = 50  # keep reports bounded when thousands of requests fail


@dataclass
class OperationReport:
    """What an adapter run attempted. Adapters call the record_* methods."""

    attempted: int = 0
    completed: int = 0
    failed: int = 0
    skipped: int = 0  # refused by policy before sending (e.g. out-of-scope URL)
    warnings: list[str] = field(default_factory=list)
    errors: list[AdapterError] = field(default_factory=list)
    errors_truncated: int = 0

    def record_ok(self, count: int = 1) -> None:
        self.attempted += count
        self.completed += count

    def record_failure(self, kind: ErrorKind, message: str, target: str = "") -> None:
        self.attempted += 1
        self.failed += 1
        self._add_error(AdapterError(kind, message, target))

    def mark_output_unusable(self, kind: ErrorKind, message: str, target: str = "") -> None:
        """The operation ran but its output cannot be used (e.g. unparseable XML).

        Turns the most recent "completed" operation into a failed one so a tool
        that exited 0 with garbage is not reported as a clean zero-finding scan.
        """
        if self.completed > 0:
            self.completed -= 1
            self.failed += 1
            self._add_error(AdapterError(kind, message, target))
        else:
            self.record_failure(kind, message, target)

    def accept_as_clean(self) -> bool:
        """Reclassify the most recent TOOL_EXIT failure as a normal, zero-activity
        success, and return whether one was found to reclassify.

        Some tools fold "nothing to do here" into the same non-zero exit code as
        a real malfunction (e.g. sqlmap exits 1 — with no findings and no other
        problem — when its ``--forms`` crawl finds no HTML form at all on the
        given URL). That is a legitimate negative result, not a tool failure, so
        an adapter that has confirmed the benign reason for the non-zero exit
        calls this right after ``run_command`` records it, instead of leaving it
        to make the whole run (and any capability waiting on it) look failed.
        """
        if self.errors and self.errors[-1].kind == ErrorKind.TOOL_EXIT:
            self.errors.pop()
            self.failed -= 1
            self.attempted -= 1
            self.record_ok()
            return True
        return False

    def record_skipped(self, message: str, target: str = "") -> None:
        """A policy refusal. Not a coverage failure, but never silent and never retried."""
        self.skipped += 1
        self._add_error(AdapterError(ErrorKind.POLICY, message, target))

    def warn(self, message: str) -> None:
        if len(self.warnings) < MAX_RECORDED_ERRORS:
            self.warnings.append(message)

    def _add_error(self, error: AdapterError) -> None:
        if len(self.errors) < MAX_RECORDED_ERRORS:
            self.errors.append(error)
        else:
            self.errors_truncated += 1

    @property
    def has_activity(self) -> bool:
        return self.attempted > 0 or self.skipped > 0


@dataclass(frozen=True)
class AdapterResult:
    outcome: AdapterOutcome
    attempted: int = 0
    completed: int = 0
    failed: int = 0
    skipped: int = 0
    finding_count: int = 0
    warnings: tuple[str, ...] = ()
    errors: tuple[AdapterError, ...] = ()
    errors_truncated: int = 0
    operation_id: str = ""
    finding_ids: tuple[str, ...] = ()  # evidence references

    @property
    def complete(self) -> bool:
        """True only if coverage was complete (success). Partial/failed/etc. are not."""
        return self.outcome is AdapterOutcome.SUCCESS

    @property
    def retryable(self) -> bool:
        return should_retry(list(self.errors))

    def to_dict(self) -> dict:
        return {
            "outcome": self.outcome.value,
            "complete": self.complete,
            "attempted": self.attempted, "completed": self.completed,
            "failed": self.failed, "skipped": self.skipped,
            "finding_count": self.finding_count,
            "warnings": list(self.warnings),
            "errors": [e.to_dict() for e in self.errors],
            "errors_truncated": self.errors_truncated,
            "operation_id": self.operation_id,
            "finding_ids": list(self.finding_ids),
        }


def classify_outcome(report: OperationReport, finding_count: int) -> AdapterOutcome:
    """Success / partial / failed for a run that was neither timed out nor cancelled.

    * no failures                         -> success (zero findings is still success)
    * failures, but something completed
      or findings were produced           -> partial
    * failures and nothing completed      -> failed
    Policy skips alone do not make a run partial: they are intentional and
    reported separately, but a run where *everything* was skipped did nothing.
    """
    if report.failed == 0:
        if report.skipped > 0 and report.completed == 0 and finding_count == 0:
            return AdapterOutcome.FAILED
        return AdapterOutcome.SUCCESS
    if report.completed > 0 or finding_count > 0:
        return AdapterOutcome.PARTIAL
    return AdapterOutcome.FAILED


# Task statuses (TaskResult.status) in which an adapter produced usable results:
# its findings are recorded and dependent capabilities may proceed. "partial"
# is usable but NOT complete coverage; see AdapterResult.complete.
USABLE_STATUSES = ("success", "zero_results", "partial")
