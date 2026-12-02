from __future__ import annotations

import hashlib
import subprocess
from abc import ABC, abstractmethod
from typing import Any

from redops.adapters.results import ErrorKind, OperationReport
from redops.core.scope_aware_http import DestinationRejected, HttpProtocolError, HttpResponse, redact_url
from redops.core.supervision import CancelToken, run_command

# Failures an HTTP adapter should expect and record. Anything else (TypeError,
# KeyError, ...) is a bug and must surface at the execution boundary.
EXPECTED_HTTP_ERRORS = (OSError, HttpProtocolError, DestinationRejected)


class ScopeViolationError(Exception):
    pass


class ToolAdapter(ABC):
    name: str
    phase: str
    requires_network: bool = True
    timeout_seconds: int = 120
    # Adapters that speak HTTP from Python set this; ExecutionEngine then hands
    # them a ScopedHttpClient bound to the engagement's scope before execute().
    uses_http_client: bool = False
    http_client = None
    # Set by ExecutionEngine for each run: the flag (and deadline) that tells this
    # adapter to stop. Long-running work must poll it or use run_command()/http().
    cancel_token: CancelToken | None = None
    # Set by ExecutionEngine for each run: the engagement the run belongs to, for
    # adapters that keep per-engagement state between runs (e.g. traffic_analyzer).
    engagement_id: str = ""

    @property
    def report(self) -> OperationReport:
        """What this run attempted/completed/failed. Reset by ExecutionEngine per run."""
        report = self.__dict__.get("_report")
        if report is None:
            report = self.__dict__["_report"] = OperationReport()
        return report

    def reset_report(self) -> OperationReport:
        self.__dict__["_report"] = OperationReport()
        return self.__dict__["_report"]

    def run_command(self, command: list[str], *, timeout: float | None = None) -> subprocess.CompletedProcess:
        """Run an external tool so it is terminated and reaped on timeout/cancel.

        Use this instead of subprocess.run for any engagement tool: a plain
        subprocess.run cannot be stopped from outside. Records the command in
        ``self.report``: a non-zero exit is a structured TOOL_EXIT failure and a
        missing binary a TOOL_MISSING failure (which is then raised).
        """
        try:
            proc = run_command(
                command, cancel=self.cancel_token,
                timeout=timeout if timeout is not None else self.timeout_seconds,
            )
        except FileNotFoundError as exc:
            self.report.record_failure(ErrorKind.TOOL_MISSING, f"{command[0]} is not installed", command[0])
            raise
        if proc.returncode != 0:
            tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-1:] or [""]
            self.report.record_failure(
                ErrorKind.TOOL_EXIT, f"{command[0]} exited with {proc.returncode}: {tail[0][:200]}", command[0],
            )
        else:
            self.report.record_ok()
        return proc

    def http_request(self, method: str, url: str, **kwargs) -> HttpResponse:
        """Send one scope-checked request and record the outcome in ``self.report``.

        Policy refusals are recorded as skipped (never retried); network errors as
        NETWORK failures. Both are re-raised for the caller to handle; a received
        response, whatever its status code, counts as a completed operation.
        """
        self.check_cancelled()
        try:
            resp = self.http().request(method, url, **kwargs)
        except DestinationRejected as exc:
            self.report.record_skipped(str(exc), redact_url(url))
            raise
        except EXPECTED_HTTP_ERRORS as exc:
            self.report.record_failure(ErrorKind.NETWORK, f"{type(exc).__name__}: {exc}", redact_url(url))
            raise
        self.report.record_ok()
        return resp

    def check_cancelled(self) -> None:
        """Cooperative checkpoint for loops in native Python adapters."""
        if self.cancel_token is not None:
            self.cancel_token.raise_if_stopped()

    def http(self):
        """The scope-checked HTTP client for this run. Fails closed if none was attached."""
        if self.http_client is None:
            raise ScopeViolationError(
                f"{getattr(self, 'name', type(self).__name__)}: no scope-aware HTTP client attached; "
                "engagement HTTP traffic must go through ExecutionEngine"
            )
        return self.http_client

    @abstractmethod
    def prepare(self) -> None:
        """Validate binary exists, detect version, set up temp paths."""
        ...

    @abstractmethod
    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        """Run subprocess. Scope check is performed by ExecutionEngine before this is called."""
        ...

    @abstractmethod
    def capture_stdout(self, proc: subprocess.CompletedProcess) -> str:
        """Extract raw stdout."""
        ...

    @abstractmethod
    def capture_stderr(self, proc: subprocess.CompletedProcess) -> str:
        """Extract raw stderr."""
        ...

    @abstractmethod
    def parse(self, raw: str) -> list[dict]:
        """Convert raw stdout to structured intermediate dicts."""
        ...

    @abstractmethod
    def normalize(self, parsed: list[dict]) -> list[dict]:
        """Map intermediate dicts to canonical Finding field names."""
        ...

    @abstractmethod
    def produce_findings(self, normalized: list[dict], engagement_id: str) -> list:
        """Instantiate Finding objects with full provenance fields populated."""
        ...

    @abstractmethod
    def cleanup(self) -> None:
        """Delete temp files. Called in finally block by ExecutionEngine."""
        ...

    def hash_output(self, raw: str) -> str:
        return hashlib.sha256(raw.encode()).hexdigest()
