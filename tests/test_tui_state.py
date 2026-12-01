"""TUI state: priority ordering, investigation rows, and the gate queue (no terminal needed)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.tui.state import GateQueue, finding_rows, investigation_rows


class TestFindingRows(unittest.TestCase):
    def test_sorted_by_priority_with_info_last(self):
        rows = finding_rows([
            {"severity": "info", "type": "web_path", "title": "p", "trust_score": 1.0},
            {"severity": "high", "type": "vulnerability", "title": "sqli", "trust_score": 0.9},
            {"severity": "low", "type": "vulnerability", "title": "hdr", "trust_score": 0.9},
        ])
        self.assertEqual([r[3] for r in rows], ["sqli", "hdr", "p"])
        self.assertGreater(rows[0][0], rows[1][0])


class TestInvestigationRows(unittest.TestCase):
    def test_reads_only_this_engagements_results(self):
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / "ops.jsonl"
            lines = [
                {"event": "investigation_completed", "engagement_id": "eng-a", "finding_id": "f1",
                 "playbook": "sqli_param", "new_status": "verified", "steps_run": ["reverify_form"],
                 "pending_approvals": ["detect_sqli"]},
                {"event": "investigation_completed", "engagement_id": "eng-b", "finding_id": "f2",
                 "playbook": "exposed_path", "new_status": "blocked", "steps_run": [], "pending_approvals": []},
                {"event": "tool_operation", "engagement_id": "eng-a"},
            ]
            log.write_text("\n".join(json.dumps(x) for x in lines) + "\nnot json\n", encoding="utf-8")
            rows = investigation_rows(log, "eng-a")
        self.assertEqual(rows, [("f1", "sqli_param", "verified", "reverify_form", "detect_sqli")])

    def test_missing_log_is_empty(self):
        self.assertEqual(investigation_rows(Path("/nonexistent/ops.jsonl"), "eng-a"), [])


class TestGateQueue(unittest.TestCase):
    def test_raise_is_non_blocking_and_deduped(self):
        q = GateQueue()
        orch = MagicMock()
        q.raise_gate("eng-1", "exploitation", "needs approval", orch)
        q.raise_gate("eng-1", "exploitation", "needs approval", orch)
        self.assertEqual(len(q.pending("eng-1")), 1)

    def test_approve_calls_orchestrator(self):
        q = GateQueue()
        orch = MagicMock()
        q.raise_gate("eng-1", "exploitation", "x", orch)
        self.assertTrue(q.decide("eng-1", "exploitation", approve=True))
        orch.approve_gate.assert_called_once_with("eng-1", "exploitation")
        self.assertEqual(q.pending("eng-1"), [])

    def test_decline_does_not_abort_and_is_not_reraised(self):
        q = GateQueue()
        orch = MagicMock()
        q.raise_gate("eng-1", "exploitation", "x", orch)
        q.decide("eng-1", "exploitation", approve=False)
        orch.decline_gate.assert_called_once_with("eng-1", "exploitation")
        orch.abort.assert_not_called()
        q.raise_gate("eng-1", "exploitation", "x", orch)
        self.assertEqual(q.pending("eng-1"), [])

    def test_discard_forgets_unanswered_gates_of_an_ended_run(self):
        q = GateQueue()
        q.raise_gate("eng-1", "exploitation", "x", MagicMock())
        q.raise_gate("eng-2", "exploitation", "x", MagicMock())
        q.discard("eng-1")
        self.assertEqual(q.pending("eng-1"), [])
        self.assertEqual(len(q.pending("eng-2")), 1)
        self.assertFalse(q.decide("eng-1", "exploitation", approve=True))

    def test_decide_passes_the_actor_to_the_orchestrator(self):
        q = GateQueue()
        orch = MagicMock()
        q.raise_gate("eng-1", "exploitation", "x", orch)
        q.decide("eng-1", "exploitation", approve=True, actor="operator(tui)")
        orch.approve_gate.assert_called_once_with("eng-1", "exploitation", actor="operator(tui)")

    def test_decide_without_pending_returns_false(self):
        self.assertFalse(GateQueue().decide("eng-1", "exploitation", approve=True))


if __name__ == "__main__":
    unittest.main()
