"""No-LLM mode: nothing calls a model, and the graph walk runs every objective it can.

Runs offline against the local fixture site (tests/fixture_support.py). The scripted LLM and
the router's decision logic fail the test if anything reaches them.
"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from redops import runtime
from redops.config import get_settings
from redops.core.event_bus import EventBus
from redops.core.llm_router import LLMDisabled, LLMRouter
from redops.core.scope_gate import ScopeDefinition
from redops.preflight import Confirmation, build_preflight
from redops.runbooks.library import get_runbook

from tests.fixture_support import FixtureSite, import_fixture_har, offline_runtime

TARGET = "127.0.0.1"


class _Settings:
    def __init__(self, enabled: bool) -> None:
        self.llm_enabled = enabled


class TestRouterWhenDisabled(unittest.TestCase):
    def test_route_and_get_provider_refuse(self):
        router = LLMRouter(_Settings(False))
        self.assertFalse(router.enabled)
        with self.assertRaises(LLMDisabled):
            router.route(mock.MagicMock())
        with self.assertRaises(LLMDisabled):
            router.get_provider("CLOUD")

    def test_enabled_by_default(self):
        self.assertTrue(LLMRouter(object()).enabled)


class TestPreflightShowsTheMode(unittest.TestCase):
    def test_mode_is_in_the_plan_and_changes_the_digest(self):
        scope = ScopeDefinition(cidr_ranges=["127.0.0.0/8"], allowed_ports=[80])
        rb = get_runbook("web-surface")
        on = build_preflight(target=TARGET, scope_definition=scope, runbook=rb, settings=_Settings(True),
                             enforce_ports=True)
        off = build_preflight(target=TARGET, scope_definition=scope, runbook=rb, settings=_Settings(False),
                              enforce_ports=True)
        self.assertTrue(on.llm_enabled)
        self.assertFalse(off.llm_enabled)
        self.assertIn("LLM              : OFF", off.render())
        self.assertNotEqual(on.digest, off.digest)  # confirming one plan does not confirm the other


class TestGoalCheckWithoutAModel(unittest.TestCase):
    def _orchestrator(self, engine):
        from redops.orchestrator import RedOpsOrchestrator
        orch = RedOpsOrchestrator.__new__(RedOpsOrchestrator)
        orch.decision_engine = engine
        return orch

    def test_no_engine_uses_the_string_match(self):
        orch = self._orchestrator(None)
        self.assertTrue(orch._condition_met("severity:high", {"severity": "high"}))
        self.assertFalse(orch._condition_met("severity:high", {"severity": "low"}))

    def test_unknown_verification_falls_through_to_the_string_match(self):
        engine = mock.MagicMock()
        engine.verify_condition.return_value = None  # the model call failed
        orch = self._orchestrator(engine)
        self.assertTrue(orch._condition_met("severity:high", {"severity": "high"}))


class TestEngagementWithoutAModel(unittest.TestCase):
    def setUp(self):
        EventBus.reset()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.site = FixtureSite()
        self.site.__enter__()
        self.addCleanup(self.site.__exit__, None, None, None)
        self.scope = ScopeDefinition(cidr_ranges=["127.0.0.0/8"], allowed_ports=[self.site.port])
        patcher = mock.patch.dict(os.environ, {"REDOPS_LLM_ENABLED": "false"})
        patcher.start()
        self.addCleanup(get_settings.cache_clear)
        self.addCleanup(patcher.stop)

    def run_runbook(self, runbook: str):
        events: list = []
        gates: list = []

        def gate(event, orch):
            phase = event.payload.get("phase", event.payload.get("reason"))
            gates.append(phase)
            orch.approve_gate(event.engagement_id, phase)

        with offline_runtime(self.dir, self.site.port) as llm, \
                mock.patch.object(LLMRouter, "_decide", side_effect=AssertionError("router decided")):
            plan = build_preflight(target=TARGET, scope_definition=self.scope, runbook=get_runbook(runbook),
                                   settings=get_settings(), enforce_ports=True)
            self.assertFalse(plan.llm_enabled)
            summary = runtime.run_engagement(
                target=TARGET, scope_definition=self.scope, scope_path=self.dir / "scope.yaml", runbook=runbook,
                gate_handler=gate, question_handler=import_fixture_har, event_printer=events.append,
                confirmation=Confirmation(plan.digest, "no-llm-test"))
            self.assertEqual(llm.calls, 0)  # the scripted model was never asked
        return summary, events, gates

    def test_web_surface_runs_every_objective_and_names_what_could_not_run(self):
        summary, events, gates = self.run_runbook("web-surface")

        tools = [e.payload.get("tool") for e in events if e.type == "ToolStarted"]
        # The first objective no longer ends as soon as one criterion is met: parameter discovery ran,
        # which is what unblocks the web vulnerability scan in the next objective.
        self.assertIn("fixture_probe", tools)  # http_probe runs between the port scan and path discovery
        self.assertIn("form_crawler", tools)
        self.assertIn("owasp_checker", tools)
        self.assertIn("traffic_analyzer", tools)  # the third objective is reached
        self.assertIn("vuln_analysis", gates)

        # Not everything could run (no nuclei / nvd_cve in the fixture): said so, not "complete".
        self.assertEqual(summary["status"], "partial")
        unrun = {u["capability"]: u["reason"] for u in summary["unrun_capabilities"]}
        self.assertEqual(set(unrun), {"vuln_scan", "cve_correlation"})
        self.assertTrue(all(unrun.values()))

        from redops.operator_view import verdict
        outcome, reasons = verdict(summary)
        self.assertEqual(outcome, "INCOMPLETE")
        self.assertTrue(any("vuln_scan" in r for r in reasons))

    def test_an_objective_where_nothing_can_run_fails_and_the_run_moves_on(self):
        summary, events, _ = self.run_runbook("passive-recon")
        # Domain-only tools cannot run against an IP: the objective fails, loudly.
        self.assertEqual(summary["status"], "failed")
        self.assertTrue(summary["failed_objectives"])
        self.assertIn("no capability could run", summary["failed_objectives"][0])


if __name__ == "__main__":
    unittest.main()
