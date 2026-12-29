"""The orchestrator wires the finding lifecycle so corroborated findings are promoted."""
from __future__ import annotations

import os
import tempfile
import unittest
from unittest.mock import patch

from redops.core.event_bus import EventBus
from redops.core.events import Event, FINDING_CREATED


def _finding(fid: str, tool: str) -> dict:
    return {"finding_id": fid, "engagement_id": "eng-1", "type": "open_port", "target": "10.0.0.5",
            "title": "10.0.0.5:22/tcp", "severity": "info", "phase": "scanning", "state": "observed",
            "producing_tool": tool, "port": 22, "evidence": {"service": "ssh"}}


class TestLifecycleWiring(unittest.TestCase):
    def test_two_tools_reporting_the_same_port_verify_it(self):
        from redops.config.settings import get_settings
        from redops.orchestrator import RedOpsOrchestrator
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {
                "REDOPS_DATABASE_PATH": f"{tmp}/db.sqlite3", "REDOPS_OPERATOR_LOG_PATH": f"{tmp}/op.log"}):
            EventBus.reset()
            orch = RedOpsOrchestrator(get_settings())
            try:
                for fid, tool in (("f1", "rustscan"), ("f2", "other_scanner")):
                    orch.event_bus.publish(Event(type=FINDING_CREATED, engagement_id="eng-1", publisher="t",
                                                 payload={"finding_id": fid, "finding": _finding(fid, tool)}))
                states = {f.finding_id: f.state for f in orch.memory_manager.get_findings(engagement_id="eng-1")}
                self.assertEqual(states["f2"], "verified")
                self.assertTrue(orch.relation_store.neighbors("f2"))
            finally:
                orch.memory_manager.close()


if __name__ == "__main__":
    unittest.main()
