"""End-to-end: preview -> confirm -> approve -> run fixture runbook -> evidence -> report -> replay.

Everything runs offline against a local synthetic site. The real runtime, planner, CyberAgent,
policy engine, scope-aware HTTP client, evidence store and report builder are exercised; only
binary tools and the hosted LLM are replaced (see tests/fixture_support.py).
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from redops import runtime
from redops.config import get_settings
from redops.core.event_bus import EventBus
from redops.core.scope_gate import ScopeDefinition
from redops.kernel.ledger import verify_ledger
from redops.kernel.replay import ReplayLog
from redops.persistence import KERNEL, store_path
from redops.preflight import Confirmation, ConfirmationRequired, build_preflight
from redops.runbooks.library import get_runbook

from tests.fixture_support import FixtureSite, import_fixture_har, offline_runtime

TARGET = "127.0.0.1"
RUNBOOK = "web-surface"


class TestEndToEndAgainstLocalFixture(unittest.TestCase):
    def setUp(self):
        EventBus.reset()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.site = FixtureSite()
        self.site.__enter__()
        self.addCleanup(self.site.__exit__, None, None, None)
        self.scope = ScopeDefinition(cidr_ranges=["127.0.0.0/8"], allowed_ports=[self.site.port])

    def plan(self):
        return build_preflight(target=TARGET, scope_definition=self.scope, runbook=get_runbook(RUNBOOK),
                               settings=get_settings(), enforce_ports=True)

    def run_engagement(self, *, confirmation, approve=True, decisions=None):
        def gate(event, orch):
            phase = event.payload.get("phase", event.payload.get("reason"))
            if decisions is not None:
                decisions.append(phase)
            (orch.approve_gate if approve else orch.decline_gate)(event.engagement_id, phase)
        return runtime.run_engagement(target=TARGET, scope_definition=self.scope,
                                      scope_path=self.dir / "scope.yaml", runbook=RUNBOOK, gate_handler=gate,
                                      question_handler=import_fixture_har, confirmation=confirmation)

    def test_full_engagement_is_previewed_confirmed_approved_persisted_reported_and_replayable(self):
        with offline_runtime(self.dir, self.site.port) as llm:
            # 1. preview: pure, sends nothing; the plan names the gate and needs confirmation
            plan = self.plan()
            self.assertTrue(plan.requires_confirmation)
            self.assertIn("vuln_analysis", plan.gates)
            self.assertEqual(self.site.requests, [])

            # 2. no confirmation -> nothing runs
            with self.assertRaises(ConfirmationRequired):
                self.run_engagement(confirmation=None)
            self.assertEqual(self.site.requests, [])
            self.assertEqual(llm.calls, 0)

            # 3. confirm the exact plan, approve the gate, run
            gates: list = []
            summary = self.run_engagement(confirmation=Confirmation(plan.digest, "e2e-test"), decisions=gates)
            eid = summary["engagement_id"]

            self.assertEqual(summary["status"], "complete")
            self.assertGreater(summary["total_findings"], 0)
            self.assertIn("vuln_analysis", gates)

            # all traffic went to the fixture on the authorized port only
            self.assertTrue(self.site.requests)
            self.assertTrue(all(h.split(":")[0] == TARGET and h.endswith(f":{self.site.port}")
                                for h, _ in self.site.requests))

            # 4. evidence is persisted with integrity intact, tied to operations
            prov = summary["provenance"]
            self.assertGreater(prov["operations"], 0)
            self.assertGreater(prov["evidence_records"], 0)
            self.assertEqual(prov["integrity_failures"], [])
            self.assertEqual(prov["persist_failures"], 0)

            # 5. report carries the findings and the audit state
            report = json.loads(Path(summary["report"]).read_text())
            self.assertTrue(report["findings"])
            self.assertTrue(any(f.get("producing_tool") == "owasp_checker" for f in report["findings"]))
            # the runbook's traffic objective asked (no capture configured), the operator
            # imported the HAR, and the passive analyzer reported on it
            self.assertTrue(any(f.get("producing_tool") == "traffic_analyzer" for f in report["findings"]))

            # 6. audit ledger is intact, records the preflight and the approval
            ledger_path = Path(get_settings().operator_log_path)
            self.assertTrue(verify_ledger(ledger_path).ok)
            text = ledger_path.read_text()
            self.assertIn("engagement_preflight", text)
            self.assertIn("OperatorApproved", text)
            self.assertIn("operator_question", text)
            self.assertIn("e2e-operator", text)

            # 7. replay: ordered timeline of what ran, rebuildable into a plan
            log = ReplayLog.from_path(store_path(get_settings(), KERNEL))
            ops = log.get_sequence(eid)
            caps = [o.capability_id for o in ops]
            self.assertEqual(caps[0], "port_scan")
            self.assertLess(caps.index("port_scan"), caps.index("web_vuln_scan"))
            self.assertEqual(caps[-2:], ["http_traffic_analysis", "client_asset_analysis"])   # last objective of the chain
            self.assertTrue(all(o.target == TARGET for o in ops))
            # the attempt that stopped to ask the operator is in the timeline, not in the rebuilt plan
            asked = [o for o in ops if o.status == "awaiting_operator"]
            self.assertEqual([o.capability_id for o in asked], ["http_traffic_analysis"])
            self.assertEqual([p["capability_id"] for p in log.rebuild_plan(eid)],
                             [o.capability_id for o in ops if o.status != "awaiting_operator"])

    def test_declined_gate_blocks_the_gated_phase_but_not_the_rest(self):
        with offline_runtime(self.dir, self.site.port):
            plan = self.plan()
            summary = self.run_engagement(confirmation=Confirmation(plan.digest, "e2e-test"), approve=False)
            eid = summary["engagement_id"]
            caps = [o.capability_id for o in ReplayLog.from_path(store_path(get_settings(), KERNEL)).get_sequence(eid)]
            self.assertIn("port_scan", caps)
            self.assertNotIn("web_vuln_scan", caps)
            self.assertGreater(summary["total_findings"], 0)  # the ungated phases still produced results

    def test_unanswered_silent_capture_is_skipped_openly_not_silently(self):
        # No question handler: the analyzer is skipped under a named actor, the objective is
        # SKIPPED (not failed), and the verdict says the run is not complete.
        from redops.operator_view import EngagementState, verdict
        with offline_runtime(self.dir, self.site.port):
            plan = self.plan()
            state = EngagementState()
            summary = runtime.run_engagement(
                target=TARGET, scope_definition=self.scope, scope_path=self.dir / "scope.yaml", runbook=RUNBOOK,
                gate_handler=lambda e, o: o.approve_gate(e.engagement_id, e.payload.get("phase")),
                confirmation=Confirmation(plan.digest, "e2e-test"), state=state)
            self.assertEqual(summary["status"], "complete")
            self.assertEqual(summary["failed_objectives"], [])
            outcome, reasons = verdict(summary, state)
            self.assertEqual(outcome, "INCOMPLETE")
            self.assertIn("1 task(s) skipped by the operator", reasons)
            self.assertEqual([a["actor"] for a in state.snapshot()["answers"]], [runtime.UNATTENDED_ACTOR])
            self.assertIn(runtime.UNATTENDED_ACTOR, Path(get_settings().operator_log_path).read_text())

    def test_out_of_scope_port_is_never_contacted(self):
        with offline_runtime(self.dir, self.site.port):
            narrow = ScopeDefinition(cidr_ranges=["127.0.0.0/8"], allowed_ports=[self.site.port + 1])
            plan = build_preflight(target=TARGET, scope_definition=narrow, runbook=get_runbook(RUNBOOK),
                                   settings=get_settings(), enforce_ports=True)
            runtime.run_engagement(target=TARGET, scope_definition=narrow, scope_path=self.dir / "scope.yaml",
                                   runbook=RUNBOOK, gate_handler=lambda e, o: o.approve_gate(
                                       e.engagement_id, e.payload.get("phase")),
                                   confirmation=Confirmation(plan.digest, "e2e-test"))
            self.assertEqual(self.site.requests, [])

    def test_runs_are_deterministic(self):
        sequences = []
        for n in range(2):
            EventBus.reset()
            workdir = self.dir / f"run{n}"
            workdir.mkdir()
            with offline_runtime(workdir, self.site.port):
                plan = self.plan()
                s = self.run_engagement(confirmation=Confirmation(plan.digest, "e2e-test"))
                ops = ReplayLog.from_path(store_path(get_settings(), KERNEL)).get_sequence(s["engagement_id"])
                sequences.append(([o.capability_id for o in ops], s["total_findings"], s["status"]))
        self.assertEqual(sequences[0], sequences[1])


if __name__ == "__main__":
    unittest.main()
