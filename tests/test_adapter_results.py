"""Ticket 04: adapter outcomes are typed, partial failures are preserved, and
retry decisions come from structured errors.
"""
from __future__ import annotations

import asyncio
import json
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace as NS

from redops.adapters.base import ToolAdapter
from redops.adapters.results import (
    USABLE_STATUSES, AdapterError, AdapterOutcome, ErrorKind, OperationReport,
    classify_outcome, should_retry,
)
from redops.adapters.scanning.form_crawler import FormCrawlerAdapter
from redops.adapters.scanning.nmap_xml import parse_nmap_xml
from redops.adapters.scanning.rustscan import RustscanAdapter
from redops.core.event_bus import EventBus
from redops.core.events import TASK_COMPLETED, TASK_FAILED
from redops.core.execution_engine import ExecutionEngine
from redops.core.memory_manager import MemoryManager
from redops.core.planner import Task
from redops.core.scope_gate import ScopeDefinition, ScopeGate
from redops.reporting.report import JsonReporter, MarkdownReporter, ReportBuilder


class TestClassification(unittest.TestCase):
    def report(self, ok=0, failed=0, skipped=0):
        r = OperationReport()
        r.record_ok(ok)
        for _ in range(failed):
            r.record_failure(ErrorKind.NETWORK, "boom")
        for _ in range(skipped):
            r.record_skipped("out of scope")
        return r

    def test_zero_findings_is_success_not_failure(self):
        self.assertIs(classify_outcome(self.report(ok=5), 0), AdapterOutcome.SUCCESS)

    def test_legacy_adapter_with_no_recorded_operations_is_success(self):
        self.assertIs(classify_outcome(OperationReport(), 0), AdapterOutcome.SUCCESS)

    def test_some_failures_is_partial(self):
        self.assertIs(classify_outcome(self.report(ok=3, failed=1), 0), AdapterOutcome.PARTIAL)
        self.assertIs(classify_outcome(self.report(ok=0, failed=2), 4), AdapterOutcome.PARTIAL)

    def test_everything_failed_is_failed(self):
        self.assertIs(classify_outcome(self.report(failed=3), 0), AdapterOutcome.FAILED)

    def test_policy_skips_alone_do_not_make_a_run_partial(self):
        self.assertIs(classify_outcome(self.report(ok=2, skipped=3), 0), AdapterOutcome.SUCCESS)

    def test_run_where_everything_was_skipped_did_nothing(self):
        self.assertIs(classify_outcome(self.report(skipped=2), 0), AdapterOutcome.FAILED)

    def test_unusable_output_turns_a_clean_run_into_a_failure(self):
        r = self.report(ok=1)
        r.mark_output_unusable(ErrorKind.PARSE, "garbage")
        self.assertEqual((r.completed, r.failed), (0, 1))
        self.assertIs(classify_outcome(r, 0), AdapterOutcome.FAILED)

    def test_error_list_is_bounded(self):
        r = OperationReport()
        for _ in range(500):
            r.record_failure(ErrorKind.NETWORK, "x")
        self.assertEqual((r.failed, len(r.errors), r.errors_truncated), (500, 50, 450))

    def test_accept_as_clean_reclassifies_a_tool_exit_as_success(self):
        r = OperationReport()
        r.record_failure(ErrorKind.TOOL_EXIT, "sqlmap exited with 1: no forms found")
        self.assertTrue(r.accept_as_clean())
        self.assertEqual((r.completed, r.failed, len(r.errors)), (1, 0, 0))
        self.assertIs(classify_outcome(r, 0), AdapterOutcome.SUCCESS)

    def test_accept_as_clean_does_nothing_without_a_tool_exit(self):
        r = OperationReport()
        r.record_failure(ErrorKind.NETWORK, "connection reset")
        self.assertFalse(r.accept_as_clean())
        self.assertEqual((r.completed, r.failed, len(r.errors)), (0, 1, 1))

    def test_accept_as_clean_on_an_empty_report_does_nothing(self):
        r = OperationReport()
        self.assertFalse(r.accept_as_clean())
        self.assertEqual((r.completed, r.failed), (0, 0))


class TestRetryPolicy(unittest.TestCase):
    def test_table(self):
        retryable = {ErrorKind.NETWORK, ErrorKind.TOOL_EXIT}
        for kind in ErrorKind:
            self.assertEqual(AdapterError(kind, "m").retryable, kind in retryable, kind)

    def test_policy_failures_are_never_retried(self):
        self.assertFalse(should_retry([AdapterError(ErrorKind.POLICY, "denied")]))

    def test_decision_needs_all_errors_transient(self):
        net, pol = AdapterError(ErrorKind.NETWORK, "n"), AdapterError(ErrorKind.POLICY, "p")
        self.assertTrue(should_retry([net, net]))
        self.assertFalse(should_retry([net, pol]))
        self.assertFalse(should_retry([]))


class _Registry:
    def __init__(self, adapter):
        self.adapter = adapter

    def resolve(self, capability, target_type, opsec):
        return self.adapter


class _Adapter(ToolAdapter):
    name = "fixture"
    phase = "recon"
    requires_network = False
    timeout_seconds = 5

    def __init__(self, behaviour):
        self.behaviour = behaviour
        self.calls = 0
        self.findings: list[dict] = []

    def prepare(self): pass

    def execute(self, target, options):
        self.calls += 1
        self.behaviour(self)
        return subprocess.CompletedProcess([], 0, "", "")

    def capture_stdout(self, proc): return ""
    def capture_stderr(self, proc): return ""
    def parse(self, raw): return []
    def normalize(self, parsed): return []
    def produce_findings(self, normalized, engagement_id): return list(self.findings)
    def cleanup(self): pass


def _run(adapter, **engine_kw):
    EventBus.reset()
    bus = EventBus.get_instance()
    events = []
    bus.subscribe(TASK_COMPLETED, events.append)
    bus.subscribe(TASK_FAILED, events.append)
    gate = ScopeGate(ScopeDefinition(domains=["app.test"]))
    engine = ExecutionEngine(gate, _Registry(adapter), bus, retry_delay=0, **engine_kw)
    task = Task(capability="subdomain_enum", target="app.test", phase="recon",
                engagement_id="eng-1", options={})
    result = asyncio.run(engine.execute_task(task))
    return engine, result, events


def _finding(i=1):
    return {"type": "subdomain", "finding_id": f"f{i}", "title": "x"}


class TestEngineOutcomes(unittest.TestCase):
    def tearDown(self):
        EventBus.reset()

    def test_clean_scan_with_zero_findings_is_distinct_from_failure(self):
        engine, result, events = _run(_Adapter(lambda a: a.report.record_ok(4)))
        self.assertEqual(result.status, "zero_results")
        self.assertIs(result.outcome, AdapterOutcome.SUCCESS)
        self.assertTrue(result.result.complete)
        self.assertEqual(events[0].type, TASK_COMPLETED)
        self.assertEqual(engine.incomplete_coverage("eng-1"), [])

    def test_partial_failure_keeps_findings_and_is_visible(self):
        def behave(a):
            a.report.record_ok(3)
            a.report.record_failure(ErrorKind.NETWORK, "ConnectionResetError", "http://app.test/x")
            a.findings = [_finding()]

        adapter = _Adapter(behave)
        engine, result, events = _run(adapter)
        self.assertEqual(result.status, "partial")
        self.assertIs(result.outcome, AdapterOutcome.PARTIAL)
        self.assertEqual(len(result.findings), 1, "findings from the completed part are kept")
        self.assertEqual((result.result.attempted, result.result.completed, result.result.failed), (4, 3, 1))
        self.assertFalse(result.result.complete)
        self.assertIn("partial", result.error)
        payload = events[0].payload
        self.assertEqual((events[0].type, payload["outcome"], payload["complete"]), (TASK_COMPLETED, "partial", False))
        self.assertEqual(adapter.calls, 1, "partial runs are not retried (would duplicate findings)")
        cov = engine.incomplete_coverage("eng-1")
        self.assertEqual([c["result"]["outcome"] for c in cov], ["partial"])
        self.assertEqual(cov[0]["result"]["errors"][0]["target"], "http://app.test/x")

    def test_total_failure_is_failed_and_transient_errors_are_retried_once(self):
        adapter = _Adapter(lambda a: a.report.record_failure(ErrorKind.NETWORK, "refused"))
        engine, result, events = _run(adapter)
        self.assertEqual(result.status, "tool_error")
        self.assertIs(result.outcome, AdapterOutcome.FAILED)
        self.assertEqual(adapter.calls, 2)
        self.assertEqual(events[-1].type, TASK_FAILED)

    def test_policy_failures_are_never_retried(self):
        adapter = _Adapter(lambda a: a.report.record_skipped("out of scope", "http://evil.example/"))
        _, result, _ = _run(adapter)
        self.assertIs(result.outcome, AdapterOutcome.FAILED)
        self.assertEqual(adapter.calls, 1)

    def test_mixed_transient_and_policy_errors_are_not_retried(self):
        def behave(a):
            a.report.record_failure(ErrorKind.NETWORK, "refused")
            a.report.record_skipped("out of scope")
        adapter = _Adapter(behave)
        _run(adapter)
        self.assertEqual(adapter.calls, 1)

    def test_unexpected_exception_cannot_become_a_clean_empty_result(self):
        def behave(a):
            {}["missing"]  # a programming error
        adapter = _Adapter(behave)
        with self.assertLogs("redops.core.execution_engine", "ERROR"):
            _, result, _ = _run(adapter)
        self.assertEqual(result.status, "tool_error")
        self.assertIs(result.outcome, AdapterOutcome.FAILED)
        self.assertEqual(result.result.errors[0].kind, ErrorKind.INTERNAL)
        self.assertIn("KeyError", result.error)
        self.assertEqual(adapter.calls, 1, "bugs are not retried")

    def test_missing_binary_is_a_permanent_failure(self):
        def behave(a):
            a.run_command(["redops-no-such-tool-xyz"])
        adapter = _Adapter(behave)
        _, result, _ = _run(adapter)
        self.assertIs(result.outcome, AdapterOutcome.FAILED)
        self.assertEqual([e.kind for e in result.result.errors], [ErrorKind.TOOL_MISSING])
        self.assertEqual(adapter.calls, 1)

    def test_nonzero_tool_exit_is_recorded_and_retryable(self):
        adapter = _Adapter(lambda a: a.run_command(["sh", "-c", "echo oops >&2; exit 3"]))
        _, result, _ = _run(adapter)
        self.assertIs(result.outcome, AdapterOutcome.FAILED)
        self.assertEqual(result.result.errors[0].kind, ErrorKind.TOOL_EXIT)
        self.assertIn("exited with 3: oops", result.result.errors[0].message)
        self.assertEqual(adapter.calls, 2)

    def test_tool_exit_error_message_skips_a_trailing_banner_line(self):
        # Regression: a tool (e.g. sqlmap) that prints a real error line and
        # then a routine trailer (a timestamp/"done" banner) on exit must have
        # the real line surfaced, not the trailer that happens to be last.
        script = (
            "echo '[*] starting'; "
            "echo '[09:03:48] [CRITICAL] there were no forms found at the given target url'; "
            "echo '[*] ending @ 09:03:48 /2027-01-02/'; "
            "exit 1"
        )
        adapter = _Adapter(lambda a: a.run_command(["sh", "-c", script]))
        _, result, _ = _run(adapter)
        self.assertIs(result.outcome, AdapterOutcome.FAILED)
        self.assertIn("CRITICAL", result.result.errors[0].message)
        self.assertNotIn("ending @", result.result.errors[0].message)

    def test_zero_exit_is_success(self):
        _, result, _ = _run(_Adapter(lambda a: a.run_command(["true"])))
        self.assertIs(result.outcome, AdapterOutcome.SUCCESS)

    def test_timeout_and_cancel_have_their_own_outcomes(self):
        import time

        def slow(a):
            while True:
                a.check_cancelled()
                time.sleep(0.01)
        adapter = _Adapter(slow)
        adapter.timeout_seconds = 0.3
        engine, result, _ = _run(adapter)
        self.assertEqual((result.status, result.outcome), ("timeout", AdapterOutcome.TIMED_OUT))
        self.assertFalse(result.result.complete)
        self.assertEqual(len(engine.incomplete_coverage("eng-1")), 1)

    def test_partial_counts_as_usable_but_not_complete(self):
        self.assertIn("partial", USABLE_STATUSES)
        self.assertNotIn("tool_error", USABLE_STATUSES)


class TestParserFailuresAreVisible(unittest.TestCase):
    def test_garbage_port_scan_output_is_not_a_clean_zero_result(self):
        adapter = RustscanAdapter()
        adapter.report.record_ok()  # the process exited 0
        self.assertEqual(adapter.parse("Segmentation fault\n"), [])
        self.assertEqual((adapter.report.completed, adapter.report.failed), (0, 1))
        self.assertIs(classify_outcome(adapter.report, 0), AdapterOutcome.FAILED)
        self.assertEqual(adapter.report.errors[0].kind, ErrorKind.PARSE)
        with self.assertRaises(ValueError):
            parse_nmap_xml("<nmaprun><host>")


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html><form action='/login'><input name='user'></form></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def _server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return srv


def _closed_port() -> int:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    srv.server_close()
    return port


class TestRealHttpAdapter(unittest.TestCase):
    def setUp(self):
        self.up = _server()
        self.up_port = self.up.server_address[1]
        self.down_port = _closed_port()

    def tearDown(self):
        self.up.shutdown()
        self.up.server_close()
        EventBus.reset()

    def _run(self, ports, target="127.0.0.1", **opts):
        EventBus.reset()
        gate = ScopeGate(ScopeDefinition(domains=["localhost"], cidr_ranges=["127.0.0.0/8"],
                                         allowed_ports=[self.up_port, self.down_port]))
        adapter = FormCrawlerAdapter()
        engine = ExecutionEngine(gate, _Registry(adapter), EventBus.get_instance(), retry_delay=0)
        task = Task(capability="web_param_discovery", target=target, phase="scanning",
                    engagement_id="eng-1", options={"ports": ports, **opts})
        return engine, asyncio.run(engine.execute_task(task)), adapter

    def test_reachable_target_is_complete(self):
        _, result, _ = self._run([self.up_port])
        self.assertEqual(result.status, "success")
        self.assertIs(result.outcome, AdapterOutcome.SUCCESS)

    def test_one_unreachable_port_makes_the_run_partial_with_findings(self):
        engine, result, _ = self._run([self.up_port, self.down_port])
        self.assertEqual(result.status, "partial")
        self.assertGreater(len(result.findings), 0)
        errs = result.result.errors
        self.assertTrue(all(e.kind is ErrorKind.NETWORK for e in errs))
        self.assertIn(str(self.down_port), errs[0].target)
        self.assertEqual(len(engine.incomplete_coverage("eng-1")), 1)

    def test_everything_unreachable_is_failed_not_empty_success(self):
        _, result, adapter = self._run([self.down_port])
        self.assertEqual(result.status, "tool_error")
        self.assertIs(result.outcome, AdapterOutcome.FAILED)

    def test_out_of_scope_url_is_reported_as_skipped_policy_not_retried(self):
        _, result, adapter = self._run([self.up_port], urls=[f"http://evil.example:{self.up_port}/x"])
        self.assertIs(result.outcome, AdapterOutcome.SUCCESS)  # the in-scope root still ran
        self.assertEqual(result.result.skipped, 1)
        self.assertEqual(result.result.errors[0].kind, ErrorKind.POLICY)

    def test_target_with_embedded_port_is_not_doubled(self):
        # A non-standard-port target can arrive as "host:port" (e.g. an operator-typed
        # "localhost:32768") rather than a bare host. Building the URL as
        # f"{scheme}://{target}:{port}" would then double the port into
        # "http://127.0.0.1:<up_port>:<up_port>/", which scope_aware_http's URL
        # parser rejects as malformed — regression test for that bug.
        _, result, _ = self._run([self.up_port], target=f"127.0.0.1:{self.up_port}")
        self.assertEqual(result.status, "success")
        self.assertIs(result.outcome, AdapterOutcome.SUCCESS)
        self.assertEqual(len(result.result.errors), 0)


class TestConsumersAndReports(unittest.TestCase):
    def test_partial_satisfies_prerequisites_and_is_flagged_in_planning_context(self):
        mem = MemoryManager(db_path=":memory:")
        mem.record_capability_run("web_path_discovery", "eng-1", status="partial")
        self.assertIn("web_path_discovery", mem.get_completed_capabilities("eng-1"))
        ctx = mem.get_planning_context(engagement_id="eng-1")
        self.assertIn("PARTIAL", repr(ctx))
        self.assertIn("web_path_discovery", repr(ctx))

    def test_reports_show_incomplete_coverage(self):
        coverage = [
            {"task_id": "t1", "capability": "web_path_discovery", "tool": "ffuf", "target": "x",
             "status": "partial",
             "result": {"outcome": "partial", "complete": False, "attempted": 4, "completed": 3,
                        "failed": 1, "errors": [{"kind": "network", "message": "reset | by peer"}]}},
            {"task_id": "t2", "capability": "port_scan", "tool": "nmap", "target": "x",
             "status": "success",
             "result": {"outcome": "success", "complete": True, "attempted": 1, "completed": 1,
                        "failed": 0, "errors": []}},
        ]
        engagement = NS(engagement_id="eng-1", target="x", target_type="domain", runbook_id="r",
                        goal_description="g", started_at=None, completed_at=None)
        report = ReportBuilder().build(engagement, [], {}, coverage=coverage)
        self.assertEqual(len(report.incomplete_coverage), 1)
        with tempfile.TemporaryDirectory() as tmp:
            JsonReporter().write(report, Path(tmp) / "r.json")
            data = json.loads((Path(tmp) / "r.json").read_text())
            MarkdownReporter().write(report, Path(tmp) / "r.md")
            md = (Path(tmp) / "r.md").read_text()
        self.assertFalse(data["summary"]["coverage_complete"])
        self.assertEqual(data["summary"]["incomplete_runs"], 1)
        self.assertEqual(len(data["coverage"]), 2)
        self.assertIn("Coverage is incomplete", md)
        self.assertIn("| web_path_discovery | ffuf | partial | 3/4 |", md)

    def test_report_without_coverage_is_unchanged_in_shape(self):
        engagement = NS(engagement_id="e", target="x", target_type="domain", runbook_id="r",
                        goal_description="g", started_at=None, completed_at=None)
        report = ReportBuilder().build(engagement, [])
        self.assertEqual(report.coverage, [])
        self.assertEqual(report.incomplete_coverage, [])


if __name__ == "__main__":
    unittest.main()
