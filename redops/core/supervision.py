"""
supervision.py — real cancellation for adapter work.

``asyncio.wait_for`` around ``run_in_executor`` only stops *waiting*: the worker
thread, and any subprocess or socket it owns, keep running and keep touching the
network. This module gives adapters something they can actually be stopped with:

* ``CancelToken`` — a thread-safe flag (plus an optional deadline) that the
  engine sets on timeout, user cancellation or shutdown, and that adapters and
  the scoped HTTP client poll between operations.
* ``run_command`` — runs a subprocess in its own process group, polls the token,
  and on cancel/timeout terminates the whole group (SIGTERM, then SIGKILL after a
  grace period) and reaps it before returning, so no tool or child is left behind.
* ``TaskState`` — the lifecycle the engine records for each task.

An adapter is "stopped" only once its worker has returned. The engine never
runs cleanup or reports a task as finished before that, and marks a worker that
will not stop as orphaned instead of pretending it did.
"""
from __future__ import annotations

import enum
import os
import signal
import subprocess
import tempfile
import threading
import time


class TaskState(str, enum.Enum):
    QUEUED = "queued"
    RUNNING = "running"
    AWAITING_OPERATOR = "awaiting_operator"   # waiting for an answer from core.operator_input
    CANCELLING = "cancelling"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"
    COMPLETED = "completed"
    FAILED = "failed"


TERMINAL_STATES = frozenset({
    TaskState.CANCELLED, TaskState.TIMED_OUT, TaskState.COMPLETED, TaskState.FAILED,
})


class AdapterCancelled(Exception):
    """The adapter's work was stopped because the task was cancelled."""


class AdapterTimeout(Exception):
    """The adapter's work was stopped because its time budget ran out."""


class CancelToken:
    """Cooperative cancellation flag with an optional monotonic deadline.

    Safe to share between the event loop and worker threads. ``cancel`` is
    idempotent: the first reason wins.
    """

    def __init__(self, timeout: float | None = None) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._reason = ""
        self.deadline = time.monotonic() + timeout if timeout is not None else None

    def cancel(self, reason: str = "cancelled") -> bool:
        """Request cancellation. Returns True only for the call that set it."""
        with self._lock:
            if self._event.is_set():
                return False
            self._reason = reason
            self._event.set()
            return True

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    @property
    def reason(self) -> str:
        return self._reason

    def remaining(self) -> float | None:
        if self.deadline is None:
            return None
        return max(0.0, self.deadline - time.monotonic())

    @property
    def expired(self) -> bool:
        return self.deadline is not None and time.monotonic() >= self.deadline

    def raise_if_stopped(self) -> None:
        """Raise AdapterCancelled / AdapterTimeout if this run should stop now."""
        if self._event.is_set():
            if self._reason == "timeout":
                raise AdapterTimeout("time budget exceeded")
            raise AdapterCancelled(self._reason or "cancelled")
        if self.expired:
            raise AdapterTimeout("time budget exceeded")

    def wait(self, timeout: float) -> bool:
        """Sleep up to ``timeout`` seconds; returns True if cancelled meanwhile."""
        return self._event.wait(timeout)


def _signal_group(proc: subprocess.Popen, sig: int) -> None:
    try:
        if os.name == "posix":
            os.killpg(proc.pid, sig)
        elif sig == signal.SIGKILL:
            proc.kill()
        else:
            proc.terminate()
    except (ProcessLookupError, PermissionError):
        pass


def terminate_process_tree(proc: subprocess.Popen, grace: float = 5.0) -> None:
    """Stop ``proc`` and everything in its process group, and reap it.

    SIGTERM first so tools can flush output, SIGKILL if the group is still alive
    after ``grace`` seconds. Returns only after ``proc`` has exited.
    """
    if proc.poll() is None:
        _signal_group(proc, signal.SIGTERM)
        try:
            proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            pass
    # Children can outlive the group leader, so signal the group regardless.
    _signal_group(proc, signal.SIGKILL)
    try:
        proc.wait(timeout=grace)
    except subprocess.TimeoutExpired:  # pragma: no cover - unkillable (D-state)
        pass


def run_command(
    command: list[str],
    *,
    cancel: CancelToken | None = None,
    timeout: float | None = None,
    grace: float = 5.0,
    poll_interval: float = 0.1,
) -> subprocess.CompletedProcess:
    """Run ``command`` like ``subprocess.run(capture_output=True, text=True)`` but
    stoppable.

    Raises AdapterCancelled or AdapterTimeout after the process tree has been
    terminated and reaped. ``timeout`` and the token's deadline both apply; the
    sooner one wins.
    """
    token = cancel or CancelToken()
    limit = timeout
    remaining = token.remaining()
    if remaining is not None:
        limit = remaining if limit is None else min(limit, remaining)
    deadline = time.monotonic() + limit if limit is not None else None

    token.raise_if_stopped()
    # Output goes to temp files, not pipes, so a chatty tool can never block on a
    # full pipe while we are polling for cancellation.
    with tempfile.TemporaryFile("w+b") as out, tempfile.TemporaryFile("w+b") as err:
        proc = subprocess.Popen(
            command, stdout=out, stderr=err, stdin=subprocess.DEVNULL,
            start_new_session=(os.name == "posix"),
        )
        try:
            while True:
                try:
                    proc.wait(timeout=poll_interval)
                    break
                except subprocess.TimeoutExpired:
                    pass
                if token.cancelled:
                    terminate_process_tree(proc, grace)
                    token.raise_if_stopped()
                if deadline is not None and time.monotonic() >= deadline:
                    terminate_process_tree(proc, grace)
                    raise AdapterTimeout(f"{command[0]} exceeded its time budget")
        except BaseException:
            # Whatever interrupted us (including KeyboardInterrupt), never leave
            # the tool running.
            terminate_process_tree(proc, grace)
            raise
        out.seek(0)
        err.seek(0)
        return subprocess.CompletedProcess(
            command, proc.returncode,
            out.read().decode(errors="replace"), err.read().decode(errors="replace"),
        )
