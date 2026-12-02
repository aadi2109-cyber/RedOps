"""The TUI bridge drives the real runtime end to end against the offline local fixture:
plan -> confirm -> run -> gate pushed to the UI -> operator approves -> findings, stream,
audit and verdict are all readable through the bridge."""
from __future__ import annotations

import tempfile
import threading
import time
import unittest
from pathlib import Path

from redops.config import get_settings
from redops.core.event_bus import EventBus
from redops.tui import bridge as B

from tests.fixture_support import FIXTURE_HAR, FixtureSite, offline_runtime

RUNBOOK = "web-surface"


class TestBridgeEndToEnd(unittest.TestCase):
    def setUp(self):
        EventBus.reset()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.site = FixtureSite()
        self.site.__enter__()
        self.addCleanup(self.site.__exit__, None, None, None)
        self.scope = self.dir / "scope.yaml"
        self.scope.write_text(f"cidr_ranges: [127.0.0.0/8]\nallowed_ports: [{self.site.port}]\n")
        self.pushes: list[dict] = []
        self.done = threading.Event()
        self.gate_seen = threading.Event()

        def write(obj):
            self.pushes.append(obj)
            if obj.get("push") == "gate":
                self.gate_seen.set()
            if obj.get("push") == "run_finished":
                self.done.set()
        test = self

        class AnsweringBridge(B.Bridge):
            """The operator answers a gate the moment it is raised (synchronously, so the test is not timing
            dependent), through the bridge's own decide."""
            def _on_gate(self, run, event, orchestrator):
                super()._on_gate(run, event, orchestrator)
                phase = str(event.payload.get("phase", event.payload.get("reason", "?")))
                if self.gates.pending(run.engagement_id):   # a re-raised, already decided gate is not shown again
                    self.m_decide(run.engagement_id, phase, test.decision)
                    test.answered.append(phase)
            def _on_question(self, run, event, orchestrator):
                """The operator imports the captured HAR through the bridge's own answer."""
                super()._on_question(run, event, orchestrator)
                test.questions.append(event.payload["reason"])
                self.m_answer(run.engagement_id, event.payload["question_id"], "import_har", FIXTURE_HAR)
        self.questions: list[str] = []
        self.decision = True
        self.answered: list[str] = []
        self.bridge = AnsweringBridge(write)

    def run_through_the_bridge(self, decision: bool):
        br = self.bridge
        plan = br.m_plan(target="127.0.0.1", scope=str(self.scope), runbook=RUNBOOK)
        self.assertTrue(plan["requires_confirmation"])
        self.assertEqual(self.site.requests, [], "planning must not send traffic")
        with self.assertRaises(ValueError):
            br.m_start(plan["digest"], confirmed=False)
        self.assertEqual(self.site.requests, [])
        self.decision = decision
        eid = br.m_start(plan["digest"], confirmed=True)["engagement_id"]
        self.assertTrue(self.done.wait(60), "run did not finish")
        return eid, list(self.answered)

    def test_approved_run_is_audited_visible_and_reported_honestly(self):
        with offline_runtime(self.dir, self.site.port):
            eid, answered = self.run_through_the_bridge(True)
            self.assertIn("vuln_analysis", answered)
            fin = [p for p in self.pushes if p.get("push") == "run_finished"][-1]["data"]
            self.assertEqual(fin["status"], "complete")
            # tasks blocked while the gate was pending re-ran after approval, so the run is clean
            self.assertEqual(fin["outcome"], "complete", fin["reasons"])

            snap = self.bridge.m_snapshot(eid)
            self.assertTrue(snap["findings"])
            # no capture configured -> the question reached the UI and the HAR answer was used
            self.assertEqual(self.questions, ["not_configured"])
            self.assertTrue(any(p.get("push") == "question" for p in self.pushes))
            self.assertEqual(snap["questions"], [])
            self.assertEqual(snap["audit"]["state"], "ok")
            self.assertTrue(any(a["decision"] == "approved" and a["actor"] == B.ACTOR for a in snap["approvals"]))
            phases = {p["phase"]: p for p in snap["phases"]}
            # an IP target has no recon capability, so the kill chain does not list recon at all
            self.assertEqual(list(phases), ["scanning", "vuln_analysis"])
            self.assertEqual(phases["scanning"]["state"], "DONE")
            self.assertEqual(phases["vuln_analysis"]["state"], "DONE")   # approved and ran: not stuck on GATE
            self.assertEqual(snap["runbook_gates"], ["vuln_analysis"])
            self.assertTrue(snap["report"])
            self.assertFalse(any(i["playbook"] == "" for i in snap["investigations"]))

            stream = self.bridge.m_stream(eid)
            tags = {e["tag"] for e in stream["events"]}
            self.assertIn("EXEC", tags)
            self.assertIn("TASK", tags)
            self.assertIn("SCOPE:PASS", tags)
            self.assertIn("ASK:PENDING", tags)
            self.assertIn("ASK:ANSWERED", tags)
            self.assertNotIn("SCOPE:DENY", tags)

            audit = self.bridge.m_audit(eid)
            self.assertTrue(audit["verification"]["ok"])
            self.assertGreater(audit["verification"]["records"], 0)
            ledger = Path(get_settings().operator_log_path).read_text()
            self.assertIn("engagement_preflight", ledger)
            self.assertIn(B.ACTOR, ledger)  # who confirmed the plan is on the ledger
            self.assertTrue(self.site.requests)
            self.assertTrue(all(h.endswith(f":{self.site.port}") for h, _ in self.site.requests))

            engagements = self.bridge.m_engagements()
            self.assertEqual(engagements[0]["engagement_id"], eid)

    def test_declined_gate_is_recorded_and_the_run_is_not_called_clean(self):
        with offline_runtime(self.dir, self.site.port):
            eid, answered = self.run_through_the_bridge(False)
            snap = self.bridge.m_snapshot(eid)
            self.assertTrue(any(a["decision"] == "declined" for a in snap["approvals"]))
            fin = [p for p in self.pushes if p.get("push") == "run_finished"][-1]["data"]
            if any(t["kind"] == "blocked" for t in snap["tasks"]):
                self.assertEqual(fin["outcome"], "INCOMPLETE")
            phases = {p["phase"]: p for p in snap["phases"]}
            self.assertEqual(phases["vuln_analysis"]["state"], "DECLINED")   # not GATE (answered) and not DONE
            self.assertTrue(phases["vuln_analysis"]["incomplete"])


if __name__ == "__main__":
    unittest.main()
