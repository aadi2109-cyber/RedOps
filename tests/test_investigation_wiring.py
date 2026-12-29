"""AgentLoop wiring: investigation results reach the ledger and the event bus."""
from __future__ import annotations

import asyncio
import unittest
from unittest.mock import MagicMock
from types import SimpleNamespace as NS

import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.core.agent_loop import AgentLoop
from redops.core.execution_engine import TaskResult


class TestInvestigationWiring(unittest.TestCase):
    def _loop(self, findings):
        memory = MagicMock()
        memory.get_findings.return_value = findings
        ledger = MagicMock()
        orch = NS(_audit=ledger)
        bus = MagicMock()
        loop = AgentLoop(planner=MagicMock(), execution_engine=MagicMock(), memory_manager=memory,
                         event_bus=bus, config=MagicMock(), orchestrator=orch)
        cyber = MagicMock()
        cyber._execute_capability = _async_returning(TaskResult(task_id="t", status="success", findings=[]))
        loop.set_cyber_agent(cyber)
        return loop, ledger, bus

    def test_each_investigated_finding_is_written_to_ledger(self):
        findings = [{"finding_id": "f1", "type": "web_path", "severity": "medium",
                     "title": "Sensitive Path Exposed", "value": "http://x/p", "state": "observed",
                     "trust_score": 0.9}]
        loop, ledger, bus = self._loop(findings)
        asyncio.run(loop._run_investigations(NS(), "eng-1", "url", None))
        ledger.emit.assert_called_once()
        args, kwargs = ledger.emit.call_args
        self.assertEqual(args[0], "investigation_completed")
        self.assertEqual(kwargs["finding_id"], "f1")
        self.assertEqual(kwargs["playbook"], "exposed_path")

    def test_a_step_the_contract_rejects_blocks_that_finding_not_the_run(self):
        from redops.core.task_contract import TaskContractError
        findings = [{"finding_id": "f1", "type": "web_path", "severity": "medium",
                     "title": "Sensitive Path Exposed", "value": "http://x/p", "state": "observed",
                     "trust_score": 0.9}]
        loop, ledger, bus = self._loop(findings)

        async def boom(*a, **k):
            raise TaskContractError("option 'urls' is not allowed")

        loop._cyber_agent._execute_capability = boom
        report = asyncio.run(loop._run_investigations(NS(), "eng-1", "url", None))
        self.assertEqual(report.blocked, ["f1"])
        self.assertEqual(ledger.emit.call_args.kwargs["new_status"], "blocked")

    def test_no_findings_no_ledger_entries(self):
        loop, ledger, bus = self._loop([])
        asyncio.run(loop._run_investigations(NS(), "eng-1", "url", None))
        ledger.emit.assert_not_called()


def _async_returning(value):
    async def fn(*a, **k):
        return value
    return fn


if __name__ == "__main__":
    unittest.main()
