"""Ticket 03: timeouts and cancellation stop the actual work, not just the wait.

Fixture adapters run real subprocesses (sleep/sh) and real worker threads. Each
test checks the work itself ended: the process tree is gone, the thread has
returned and stopped mutating state, and cleanup ran only after that.
"""
from __future__ import annotations

import asyncio
import os
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from redops.adapters.base import ToolAdapter
from redops.core.event_bus import EventBus
from redops.core.execution_engine import ExecutionEngine
from redops.core.planner import Task
from redops.core.scope_aware_http import ScopedHttpClient
from redops.core.scope_gate import ScopeDefinition, ScopeGate
from redops.core.supervision import (
    AdapterCancelled, AdapterTimeout, CancelToken, TaskState, run_command,
)


def _alive(pid: int) -> bool:
    """True if pid is a live (non-zombie) process."""
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except (FileNotFoundError, ProcessLookupError):
        return False
    return state != "Z"


def _read_pid(path: Path, wait: float = 5.0) -> int:
    end = time.monotonic() + wait
    while time.monotonic() < end:
        try:
            text = path.read_text().strip()
            if text:
                return int(text)
        except (FileNotFoundError, ValueError):
            pass
        time.sleep(0.02)
    raise AssertionError(f"{path} never written")


async def _await_pid(path: Path, wait: float = 5.0) -> int:
    """Like _read_pid but yields to the event loop so the worker can start."""
    end = time.monotonic() + wait
    while time.monotonic() < end:
        try:
            text = path.read_text().strip()
            if text:
                return int(text)
        except (FileNotFoundError, ValueError):
            pass
        await asyncio.sleep(0.02)
    raise AssertionError(f"{path} never written")


class _Registry:
    def __init__(self, adapter):
        self.adapter = adapter

    def resolve(self, capability, target_type, opsec):
        return self.adapter


class _BaseFixtureAdapter(ToolAdapter):
    name = "fixture"
    phase = "recon"
    requires_network = False
    timeout_seconds = 1

    def __init__(self):
        self.cleanup_calls = 0
        self.parse_calls = 0
        self.returned = threading.Event()

    def prepare(self): pass
    def capture_stdout(self, proc): return ""
    def capture_stderr(self, proc): return ""

    def parse(self, raw):
        self.parse_calls += 1
        return []

    def normalize(self, parsed): return []
    def produce_findings(self, normalized, engagement_id): return []

    def cleanup(self):
        self.cleanup_calls += 1


class _ProcessAdapter(_BaseFixtureAdapter):
    """Runs a shell that records its own pid and its background child's pid."""

    def __init__(self, workdir: Path, script: str | None = None):
        super().__init__()
        self.pid_file = workdir / "pid"
        self.child_file = workdir / "child"
        self.script = script or (
            f"echo $$ > {self.pid_file}; sleep 60 & echo $! > {self.child_file}; wait"
        )

    def execute(self, target, options):
        try:
            return self.run_command(["sh", "-c", self.script])
        finally:
            self.returned.set()


class _CooperativeAdapter(_BaseFixtureAdapter):
    """Native Python loop that checks for cancellation between steps."""

    def __init__(self):
        super().__init__()
        self.steps = 0

    def execute(self, target, options):
        try:
            while True:
                self.check_cancelled()
                self.steps += 1
                time.sleep(0.01)
        finally:
            self.returned.set()


class _StubbornAdapter(_BaseFixtureAdapter):
    """Ignores cancellation for a fixed time (a misbehaving adapter)."""

    def __init__(self, busy_for: float):
        super().__init__()
        self.busy_for = busy_for
        self.cleanup_after_return = None

    def execute(self, target, options):
        time.sleep(self.busy_for)
        self.returned.set()
        return subprocess.CompletedProcess([], 0, "", "")

    def cleanup(self):
        super().cleanup()
        self.cleanup_after_return = self.returned.is_set()


def _engine(adapter, **kw):
    EventBus.reset()
    gate = ScopeGate(ScopeDefinition(domains=["app.test"]))
    return ExecutionEngine(gate, _Registry(adapter), EventBus.get_instance(), **kw)


def _task(task_id="t1"):
    t = Task(capability="subdomain_enum", target="app.test", phase="recon",
             engagement_id="eng-1", options={})
    t.id = task_id
    return t


class TestRunCommand(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_normal_run_captures_output(self):
        proc = run_command(["sh", "-c", "echo out; echo err >&2; exit 3"])
        self.assertEqual((proc.returncode, proc.stdout.strip(), proc.stderr.strip()), (3, "out", "err"))

    def test_large_output_does_not_deadlock(self):
        proc = run_command(["sh", "-c", "head -c 5000000 /dev/zero | tr '\\0' x"], timeout=20)
        self.assertEqual(len(proc.stdout), 5_000_000)

    def test_timeout_terminates_and_reaps_process_tree(self):
        script = f"echo $$ > {self.dir}/pid; sleep 60 & echo $! > {self.dir}/child; wait"
        with self.assertRaises(AdapterTimeout):
            run_command(["sh", "-c", script], timeout=0.5, grace=1)
        for name in ("pid", "child"):
            self.assertFalse(_alive(_read_pid(self.dir / name)), f"{name} still running")

    def test_cancel_from_another_thread(self):
        token = CancelToken()
        script = f"echo $$ > {self.dir}/pid; sleep 60"
        threading.Timer(0.3, token.cancel, args=("user",)).start()
        started = time.monotonic()
        with self.assertRaises(AdapterCancelled):
            run_command(["sh", "-c", script], cancel=token, timeout=30, grace=1)
        self.assertLess(time.monotonic() - started, 5)
        self.assertFalse(_alive(_read_pid(self.dir / "pid")))

    def test_sigterm_ignoring_process_is_killed_after_grace(self):
        script = f"trap '' TERM; echo $$ > {self.dir}/pid; while true; do sleep 1; done"
        started = time.monotonic()
        with self.assertRaises(AdapterTimeout):
            run_command(["sh", "-c", script], timeout=0.4, grace=0.5)
        self.assertLess(time.monotonic() - started, 5)
        self.assertFalse(_alive(_read_pid(self.dir / "pid")))

    def test_already_cancelled_token_never_starts_the_process(self):
        token = CancelToken()
        token.cancel("user")
        marker = self.dir / "ran"
        with self.assertRaises(AdapterCancelled):
            run_command(["sh", "-c", f"touch {marker}"], cancel=token)
        self.assertFalse(marker.exists())

    def test_token_deadline_applies(self):
        token = CancelToken(timeout=0.3)
        with self.assertRaises(AdapterTimeout):
            run_command(["sleep", "60"], cancel=token, timeout=30, grace=1)

    def test_cancel_is_idempotent_and_first_reason_wins(self):
        token = CancelToken()
        self.assertTrue(token.cancel("user"))
        self.assertFalse(token.cancel("timeout"))
        self.assertEqual(token.reason, "user")


class TestEngineSupervision(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()
        EventBus.reset()

    def test_timed_out_subprocess_adapter_stops_its_work(self):
        adapter = _ProcessAdapter(self.dir)
        engine = _engine(adapter)
        result = asyncio.run(engine.execute_task(_task()))
        self.assertEqual(result.status, "timeout")
        self.assertTrue(result.worker_stopped)
        self.assertTrue(adapter.returned.is_set(), "worker returned before the engine reported the timeout")
        for name in ("pid", "child"):
            self.assertFalse(_alive(_read_pid(self.dir / name)), f"{name} still running after timeout")
        self.assertEqual(engine.task_state("t1"), TaskState.TIMED_OUT)
        self.assertEqual(adapter.cleanup_calls, 1)
        self.assertEqual(adapter.parse_calls, 0, "no results are processed after a timeout")

    def test_timed_out_python_adapter_stops_mutating_state(self):
        adapter = _CooperativeAdapter()
        engine = _engine(adapter)
        result = asyncio.run(engine.execute_task(_task()))
        self.assertEqual(result.status, "timeout")
        self.assertTrue(adapter.returned.is_set())
        steps = adapter.steps
        time.sleep(0.3)
        self.assertEqual(adapter.steps, steps, "worker kept running after the timeout was reported")

    def test_user_cancellation_of_subprocess(self):
        adapter = _ProcessAdapter(self.dir)
        adapter.timeout_seconds = 60
        engine = _engine(adapter)

        async def scenario():
            run = asyncio.ensure_future(engine.execute_task(_task()))
            await _await_pid(self.dir / "pid")
            await asyncio.sleep(0.2)
            self.assertEqual(engine.task_state("t1"), TaskState.RUNNING)
            self.assertTrue(engine.cancel_task("t1"))
            self.assertTrue(engine.cancel_task("t1"))  # repeated cancel is safe
            result = await asyncio.wait_for(run, 20)
            self.assertFalse(engine.cancel_task("t1"), "nothing left to cancel")
            return result

        started = time.monotonic()
        result = asyncio.run(scenario())
        self.assertLess(time.monotonic() - started, 15, "cancel must not wait for the full timeout")
        self.assertEqual(result.status, "cancelled")
        self.assertTrue(result.worker_stopped)
        self.assertEqual(engine.task_state("t1"), TaskState.CANCELLED)
        for name in ("pid", "child"):
            self.assertFalse(_alive(_read_pid(self.dir / name)))
        self.assertEqual(adapter.parse_calls, 0)
        self.assertEqual(adapter.cleanup_calls, 1)

    def test_cancelling_unknown_task_is_a_noop(self):
        engine = _engine(_CooperativeAdapter())
        self.assertFalse(engine.cancel_task("nope"))
        self.assertEqual(engine.cancel_all(), 0)

    def test_shutdown_stops_running_tasks_and_is_idempotent(self):
        adapter = _CooperativeAdapter()
        adapter.timeout_seconds = 60
        engine = _engine(adapter)

        async def scenario():
            run = asyncio.ensure_future(engine.execute_task(_task()))
            await asyncio.sleep(0.2)
            clean = await engine.shutdown()
            again = await engine.shutdown()
            result = await asyncio.wait_for(run, 10)
            late = await engine.execute_task(_task("t2"))
            return clean, again, result, late

        clean, again, result, late = asyncio.run(scenario())
        self.assertTrue(clean and again)
        self.assertEqual(result.status, "cancelled")
        self.assertTrue(adapter.returned.is_set())
        self.assertEqual(late.status, "cancelled")
        self.assertEqual(engine.task_state("t2"), TaskState.CANCELLED)

    def test_event_loop_cancellation_stops_the_worker(self):
        """Ctrl-C style: the awaiting task is cancelled, the work must still stop."""
        adapter = _ProcessAdapter(self.dir)
        adapter.timeout_seconds = 60
        engine = _engine(adapter)

        async def scenario():
            run = asyncio.ensure_future(engine.execute_task(_task()))
            await _await_pid(self.dir / "pid")
            await asyncio.sleep(0.2)
            run.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await run

        asyncio.run(scenario())
        self.assertTrue(adapter.returned.is_set())
        for name in ("pid", "child"):
            self.assertFalse(_alive(_read_pid(self.dir / name)))

    def test_worker_that_will_not_stop_is_marked_orphaned_not_stopped(self):
        adapter = _StubbornAdapter(busy_for=1.0)
        adapter.timeout_seconds = 0.2
        engine = _engine(adapter, stop_grace=0.2)

        async def scenario():
            result = await engine.execute_task(_task())
            snapshot = (
                set(engine.orphaned_task_ids()), engine.task_state("t1"),
                adapter.cleanup_calls, adapter.returned.is_set(),
            )
            await asyncio.sleep(1.5)  # let the stubborn worker finish
            return result, snapshot

        result, (orphans, state, cleanups, returned) = asyncio.run(scenario())
        self.assertEqual(result.status, "timeout")
        self.assertFalse(result.worker_stopped)
        self.assertEqual(orphans, {"t1"})
        self.assertEqual(state, TaskState.CANCELLING, "must not claim the task stopped")
        self.assertEqual((cleanups, returned), (0, False), "no cleanup while the worker still runs")
        # Once the worker finally returns, it is no longer orphaned and cleanup ran after it.
        self.assertEqual(engine.orphaned_task_ids(), set())
        self.assertEqual(engine.task_state("t1"), TaskState.CANCELLED)
        self.assertEqual(adapter.cleanup_calls, 1)
        self.assertTrue(adapter.cleanup_after_return)

    def test_cleanup_failure_does_not_break_the_result(self):
        adapter = _CooperativeAdapter()

        def broken_cleanup():
            adapter.cleanup_calls += 1
            raise RuntimeError("cleanup exploded")

        adapter.cleanup = broken_cleanup
        result = asyncio.run(_engine(adapter).execute_task(_task()))
        self.assertEqual(result.status, "timeout")
        self.assertEqual(adapter.cleanup_calls, 1)

    def test_cancelled_results_are_not_retried(self):
        adapter = _CooperativeAdapter()
        adapter.timeout_seconds = 60
        engine = _engine(adapter)
        calls = []
        original = engine._run_once

        async def counting(*a, **kw):
            calls.append(1)
            return await original(*a, **kw)

        engine._run_once = counting

        async def scenario():
            run = asyncio.ensure_future(engine.execute_task(_task()))
            await asyncio.sleep(0.2)
            engine.cancel_task("t1")
            return await asyncio.wait_for(run, 10)

        self.assertEqual(asyncio.run(scenario()).status, "cancelled")
        self.assertEqual(len(calls), 1)


class _SlowHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "1000")
        self.end_headers()
        try:
            for _ in range(1000):
                self.wfile.write(b"x")
                self.wfile.flush()
                time.sleep(0.1)
        except OSError:
            pass

    def log_message(self, *args):
        pass


class TestHttpCancellation(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _SlowHandler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        gate = ScopeGate(ScopeDefinition(cidr_ranges=["127.0.0.0/8"]))
        self.url = f"http://127.0.0.1:{self.port}/"
        self.gate = gate

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def test_trickling_body_cannot_outlast_the_total_budget(self):
        client = ScopedHttpClient(self.gate)
        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            client.get(self.url, timeout=5, total_timeout=0.6, max_body_bytes=1000)
        self.assertLess(time.monotonic() - started, 3)

    def test_cancelled_token_stops_a_download_in_progress(self):
        token = CancelToken()
        client = ScopedHttpClient(self.gate, cancel_token=token)
        threading.Timer(0.4, token.cancel, args=("user",)).start()
        started = time.monotonic()
        with self.assertRaises(AdapterCancelled):
            client.get(self.url, timeout=5, total_timeout=30, max_body_bytes=1000)
        self.assertLess(time.monotonic() - started, 3)

    def test_cancelled_token_sends_nothing(self):
        token = CancelToken()
        token.cancel("user")
        client = ScopedHttpClient(self.gate, cancel_token=token,
                                  connection_factory=lambda d, t: self.fail("connected after cancel"))
        with self.assertRaises(AdapterCancelled):
            client.get(self.url)


if __name__ == "__main__":
    unittest.main()
