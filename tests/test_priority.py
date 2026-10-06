"""Finding priority ordering and chain edge vocabulary."""
from __future__ import annotations

import unittest

import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.core.priority import priority
from redops.kernel import relations


class TestPriority(unittest.TestCase):
    def test_info_scores_zero(self):
        self.assertEqual(priority("info", 1.0, "web_path"), 0.0)

    def test_higher_severity_ranks_first(self):
        high = priority("high", 0.9, "vulnerability")
        low = priority("low", 0.9, "vulnerability")
        self.assertGreater(high, low)

    def test_auth_required_lowers_exposure(self):
        open_ = priority("high", 0.9, "vulnerability", {})
        authed = priority("high", 0.9, "vulnerability", {"auth_required": True})
        self.assertGreater(open_, authed)

    def test_confidence_clamped(self):
        self.assertEqual(priority("high", 5.0, "vulnerability"), priority("high", 1.0, "vulnerability"))
        self.assertEqual(priority("high", -1.0, "vulnerability"), 0.0)

    def test_unknown_type_uses_default(self):
        self.assertGreater(priority("high", 1.0, "mystery"), 0.0)


class TestChainEdgeTypes(unittest.TestCase):
    def test_chain_edge_constants(self):
        self.assertEqual(relations.ENABLES, "enables")
        self.assertEqual(relations.REQUIRES, "requires")
        self.assertEqual(relations.YIELDS, "yields")


if __name__ == "__main__":
    unittest.main()


from redops.core.finding_queue import FindingQueue


class TestFindingQueue(unittest.TestCase):
    def test_pops_highest_priority_first(self):
        q = FindingQueue()
        q.push("low", "low", 0.9, "vulnerability")
        q.push("high", "high", 0.9, "vulnerability")
        self.assertEqual(q.pop()[0], "high")
        self.assertEqual(q.pop()[0], "low")
        self.assertIsNone(q.pop())

    def test_info_never_enqueued(self):
        q = FindingQueue()
        q.push("path", "info", 1.0, "web_path")
        self.assertEqual(len(q), 0)
        self.assertIsNone(q.pop())

    def test_terminal_status_not_enqueued(self):
        q = FindingQueue()
        q.push("done", "high", 0.9, "vulnerability", status="exploited")
        self.assertEqual(len(q), 0)

    def test_rescore_supersedes_old_entry(self):
        q = FindingQueue()
        q.push("f", "low", 0.5, "vulnerability")
        q.push("f", "high", 0.9, "vulnerability")  # newer evidence re-scores it
        self.assertEqual(len(q), 1)
        fid, score = q.pop()
        self.assertEqual(fid, "f")
        self.assertAlmostEqual(score, priority("high", 0.9, "vulnerability"))
        self.assertIsNone(q.pop())

    def test_status_change_to_terminal_removes_entry(self):
        q = FindingQueue()
        q.push("f", "high", 0.9, "vulnerability")
        q.push("f", "high", 0.9, "vulnerability", status="blocked")
        self.assertEqual(len(q), 0)
        self.assertIsNone(q.pop())
