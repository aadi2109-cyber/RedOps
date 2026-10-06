"""Goal achievement: informational recon findings must never satisfy a goal."""
from __future__ import annotations

import unittest
from types import SimpleNamespace as NS
from unittest.mock import MagicMock

import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.orchestrator import RedOpsOrchestrator


def _fake_orch(condition_met=True):
    orch = MagicMock()
    orch.goal = NS(achieved=False, success_conditions=["Assess DVWA on localhost:56"],
                   achieved_condition=None, evidence_finding_id=None)
    orch._condition_met = MagicMock(return_value=condition_met)
    return orch


def _event(finding):
    return NS(payload={"finding_id": "f-1", "finding": finding}, engagement_id="eng-1")


class TestGoalCheck(unittest.TestCase):
    def test_info_open_port_does_not_achieve_goal(self):
        orch = _fake_orch(condition_met=True)
        RedOpsOrchestrator._check_goal_success(orch, _event({"type": "open_port", "severity": "info"}))
        self.assertFalse(orch.goal.achieved)
        orch._condition_met.assert_not_called()

    def test_info_web_path_does_not_achieve_goal(self):
        orch = _fake_orch(condition_met=True)
        RedOpsOrchestrator._check_goal_success(orch, _event({"type": "web_path", "severity": "info"}))
        self.assertFalse(orch.goal.achieved)

    def test_real_finding_can_achieve_goal(self):
        orch = _fake_orch(condition_met=True)
        RedOpsOrchestrator._check_goal_success(orch, _event({"type": "vulnerability", "severity": "high"}))
        self.assertTrue(orch.goal.achieved)
        self.assertEqual(orch.goal.evidence_finding_id, "f-1")

    def test_real_finding_not_matching_condition_stays_open(self):
        orch = _fake_orch(condition_met=False)
        RedOpsOrchestrator._check_goal_success(orch, _event({"type": "vulnerability", "severity": "medium"}))
        self.assertFalse(orch.goal.achieved)


if __name__ == "__main__":
    unittest.main()

