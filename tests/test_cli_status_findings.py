"""`redops status` and `redops findings` read what a run writes, and exit 0 after a run."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from unittest.mock import patch

from typer.testing import CliRunner

import redops.main as main


def _finding(fid: str, state: str, confidence: str) -> dict:
    return {"finding_id": fid, "engagement_id": "eng-1", "type": "open_port", "target": "10.0.0.5",
            "title": "10.0.0.5:22/tcp", "severity": "info", "phase": "scanning", "state": state,
            "producing_tool": "rustscan", "port": 22, "evidence": {"service": "ssh", "confidence": confidence}}


class TestStatusAndFindings(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        env = {"REDOPS_DATABASE_PATH": f"{self.tmp.name}/db.sqlite3",
               "REDOPS_OPERATOR_LOG_PATH": f"{self.tmp.name}/op.log",
               "REDOPS_REPORTS_DIR": f"{self.tmp.name}/reports"}
        patcher = patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        from redops.config.settings import get_settings
        get_settings.cache_clear()
        self.addCleanup(get_settings.cache_clear)
        from redops.core.memory_manager import MemoryManager
        from redops.persistence import KERNEL, store_path
        mm = MemoryManager(store_path(get_settings(), KERNEL))
        mm.write_finding(_finding("f1", "observed", "LOW"))
        mm.write_finding(_finding("f2", "verified", "HIGH"))
        mm.close()
        self.addCleanup(self.tmp.cleanup)

    def test_status_exits_zero_after_a_run(self):
        result = CliRunner().invoke(main.app, ["status", "--engagement-id", "eng-1"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("SCANNING: findings: 2", result.output)

    def test_findings_lists_and_filters_by_state(self):
        result = CliRunner().invoke(main.app, ["findings", "--engagement-id", "eng-1"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual({f["finding_id"] for f in json.loads(result.output)}, {"f1", "f2"})
        result = CliRunner().invoke(main.app, ["findings", "--engagement-id", "eng-1", "--min-state", "verified"])
        self.assertEqual([f["finding_id"] for f in json.loads(result.output)], ["f2"])

    def test_unknown_engagement_is_an_error(self):
        result = CliRunner().invoke(main.app, ["status", "--engagement-id", "nope"])
        self.assertEqual(result.exit_code, 1)


if __name__ == "__main__":
    unittest.main()
