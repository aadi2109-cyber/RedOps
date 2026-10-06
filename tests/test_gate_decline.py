"""Gate decline: blocks only the gated phase, never aborts the run, and is not re-asked."""
from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch
from types import SimpleNamespace as NS

import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

import redops.main as main


class TestGateDecline(unittest.TestCase):
    def setUp(self):
        main._DECLINED_GATES.clear()
        self.orch = MagicMock()
        self.event = NS(payload={"phase": "exploitation"}, engagement_id="eng-1")

    def test_no_declines_without_abort(self):
        with patch("builtins.input", return_value="n"):
            main._gate_handler(self.event, self.orch)
        self.orch.decline_gate.assert_called_once_with("eng-1", "exploitation")
        self.orch.abort.assert_not_called()

    def test_eof_declines_without_abort(self):
        with patch("builtins.input", side_effect=EOFError):
            main._gate_handler(self.event, self.orch)
        self.orch.decline_gate.assert_called_once_with("eng-1", "exploitation")
        self.orch.abort.assert_not_called()

    def test_declined_gate_is_not_asked_again(self):
        with patch("builtins.input", return_value="n") as ask:
            main._gate_handler(self.event, self.orch)
            main._gate_handler(self.event, self.orch)
        self.assertEqual(ask.call_count, 1)
        self.assertEqual(self.orch.decline_gate.call_count, 1)

    def test_yes_approves(self):
        with patch("builtins.input", return_value="y"):
            main._gate_handler(self.event, self.orch)
        self.orch.approve_gate.assert_called_once_with("eng-1", "exploitation")


if __name__ == "__main__":
    unittest.main()
