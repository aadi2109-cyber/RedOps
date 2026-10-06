"""Driver: queue order, once-per-finding, approval gating, and the investigation cap."""
from __future__ import annotations

import asyncio
import unittest

import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.core.investigation_driver import InvestigationDriver
from redops.core.investigator import StepResult


def _finding(fid, ftype, severity="high", title="", value="http://x/"):
    return {"finding_id": fid, "type": ftype, "severity": severity, "title": title,
            "value": value, "trust_score": 0.9, "state": "observed"}


def _ok_exec(log):
    async def execute(step, finding):
        log.append((finding["finding_id"], step.name))
        return StepResult(ok=True)
    return execute


class TestDriver(unittest.TestCase):
    def test_investigates_highest_priority_first_and_once(self):
        log = []
        findings = [
            _finding("low", "web_path", severity="low", title="Sensitive Path Exposed"),
            _finding("high", "web_path", severity="high", title="Sensitive Path Exposed"),
            _finding("recon", "open_port", severity="info"),
        ]
        report = asyncio.run(InvestigationDriver(findings, _ok_exec(log)).drain())
        self.assertEqual(report.investigated, ["high", "low"])  # info never queued
        self.assertEqual([fid for fid, _ in log], ["high", "low"])

    def test_exploit_step_held_until_approved(self):
        log = []
        findings = [_finding("f", "web_form", value="http://x/login")]
        drv = InvestigationDriver(findings, _ok_exec(log))
        report = asyncio.run(drv.drain())
        self.assertEqual(report.pending, [("f", "detect_sqli")])
        self.assertNotIn(("f", "detect_sqli"), log)

    def test_approval_runs_only_that_step(self):
        log = []
        findings = [_finding("f", "web_form", value="http://x/login"),
                    _finding("g", "web_form", value="http://x/other")]
        drv = InvestigationDriver(findings, _ok_exec(log))
        drv.approve("f", "detect_sqli")
        report = asyncio.run(drv.drain())
        self.assertIn(("f", "detect_sqli"), log)
        self.assertNotIn(("g", "detect_sqli"), log)
        self.assertEqual(report.pending, [("g", "detect_sqli")])

    def test_cap_limits_investigations(self):
        log = []
        findings = [_finding(f"p{i}", "web_path", title="Sensitive Path Exposed") for i in range(5)]
        report = asyncio.run(InvestigationDriver(findings, _ok_exec(log), max_findings=2).drain())
        self.assertEqual(len(report.investigated), 2)


if __name__ == "__main__":
    unittest.main()
