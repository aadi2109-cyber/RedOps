"""The deterministic port scan runs before the LLM is asked anything."""
from __future__ import annotations

import asyncio
import shutil
import subprocess
import unittest
from unittest.mock import MagicMock, patch

from redops.adapters.scanning.rustscan import RustscanAdapter
from redops.core.agent_loop import AgentLoop
from redops.core.cyber_agent import CyberAgent, ObjectiveReport
from redops.core.execution_engine import TaskResult
from redops.core.plugin_registry import PluginRegistry
from redops.core.planner import Planner
from redops.runbooks.library import get_runbook

import redops.adapters.registry  # noqa: F401  (registers adapters)

GREPPABLE = "127.0.0.1 -> [22,80,8080]\n"


class TestRustscanAdapter(unittest.TestCase):
    def test_parse_normalize_and_findings(self):
        a = RustscanAdapter()
        parsed = a.parse(GREPPABLE)
        self.assertEqual(parsed, [{"host": "127.0.0.1", "open_ports": [22, 80, 8080]}])
        items = a.normalize(parsed)
        self.assertEqual([i["port"] for i in items], [22, 80, 8080])
        self.assertTrue(all(i["type"] == "open_port" and i["protocol"] == "tcp" for i in items))
        findings = a.produce_findings(items, "eng-1")
        self.assertEqual(len(findings), 3)
        self.assertEqual(findings[0].producing_tool, "rustscan")

    def test_garbage_is_flagged_not_a_clean_zero(self):
        a = RustscanAdapter()
        a.report.record_ok()
        self.assertEqual(a.parse("Segmentation fault\n"), [])
        self.assertEqual((a.report.completed, a.report.failed), (0, 1))

    def test_rejects_port_spec_injection(self):
        with self.assertRaises(ValueError):
            RustscanAdapter().execute("127.0.0.1", {"ports": "80; id"})

    def test_command_is_greppable_and_ignores_user_config(self):
        a = RustscanAdapter()
        seen = {}
        a.run_command = lambda cmd, **kw: seen.setdefault("cmd", cmd) and subprocess.CompletedProcess(cmd, 0, "", "")
        with patch("shutil.which", return_value=None):
            a.execute("10.0.0.5", {"ports": "1-1024"})
        self.assertEqual(seen["cmd"], ["rustscan", "--no-config", "-g", "-a", "10.0.0.5", "-r", "1-1024"])

    def test_services_come_from_nmap_when_available(self):
        a = RustscanAdapter()
        xml = (
            '<nmaprun><host><address addr="127.0.0.1"/><ports>'
            '<port protocol="tcp" portid="80"><state state="open"/>'
            '<service name="http" product="nginx" version="1.25"/></port></ports></host></nmaprun>'
        )

        def fake_run(cmd, **kw):
            if cmd[0] == "nmap":
                open(cmd[cmd.index("-oX") + 1], "w").write(xml)
            return subprocess.CompletedProcess(cmd, 0, GREPPABLE if cmd[0] == "rustscan" else "", "")

        a.run_command = fake_run
        with patch("shutil.which", return_value="/usr/bin/nmap"):
            proc = a.execute("127.0.0.1", {})
        items = a.normalize(a.parse(a.capture_stdout(proc)))
        web = next(i for i in items if i["port"] == 80)
        self.assertEqual((web["service"], web["version"]), ("http", "nginx 1.25"))


class TestPortScanResolution(unittest.TestCase):
    def test_rustscan_is_the_default_port_scan_tool(self):
        # naabu is a legitimate alternate (lower priority, picked via "use": "naabu");
        # rustscan must still win when both are installed and nothing is pinned.
        reg = PluginRegistry.get_instance()
        self.assertIn("rustscan", [m.tool_id for _, m in reg._registry["port_scan"]])
        before_rustscan = reg.get_metadata("rustscan").installed
        before_naabu = reg.get_metadata("naabu").installed
        try:
            reg.set_installed("rustscan", True)
            reg.set_installed("naabu", True)
            self.assertIsInstance(reg.resolve("port_scan"), RustscanAdapter)
        finally:
            reg.set_installed("rustscan", before_rustscan)
            reg.set_installed("naabu", before_naabu)


def _planner(runbook_id):
    return Planner(MagicMock(), MagicMock(), runbook=get_runbook(runbook_id))


def _agent(planner):
    engine = MagicMock()
    calls = []

    async def execute_task(task):
        calls.append(task.capability)
        return TaskResult(task_id="t", status="success", findings=[MagicMock()])

    engine.execute_task.side_effect = execute_task
    agent = CyberAgent(MagicMock(), planner, engine, MagicMock(), MagicMock(), MagicMock())
    return agent, calls


class TestBaselineScan(unittest.TestCase):
    def run_baseline(self, runbook_id, target_type="domain"):
        planner = _planner(runbook_id)
        agent, calls = _agent(planner)
        with patch.object(planner, "make_task", side_effect=lambda cap, *a, **k: MagicMock(capability=cap.id)):
            problem = asyncio.run(agent.run_baseline_scan(MagicMock(target="x"), "eng-1", target_type, MagicMock()))
        return problem, calls

    def test_runs_port_scan_through_the_engine(self):
        problem, calls = self.run_baseline("full-pentest")
        self.assertEqual(problem, "")
        self.assertEqual(calls, ["port_scan"])

    def test_passive_runbook_skips_without_queueing_a_task(self):
        problem, calls = self.run_baseline("passive-recon")
        self.assertTrue(problem.startswith("skipped"), problem)
        self.assertEqual(calls, [])

    def test_blocked_scan_is_reported_not_silent(self):
        planner = _planner("full-pentest")
        agent, _ = _agent(planner)

        async def blocked(task):
            return TaskResult(task_id="t", status="blocked", error="out of scope")

        agent._engine.execute_task.side_effect = blocked
        with patch.object(planner, "make_task", side_effect=lambda cap, *a, **k: MagicMock(capability=cap.id)):
            problem = asyncio.run(agent.run_baseline_scan(MagicMock(target="x"), "eng-1", "domain", MagicMock()))
        self.assertIn("out of scope", problem)


class TestOrdering(unittest.TestCase):
    def test_baseline_runs_before_any_objective_llm_work(self):
        order = []
        orch = MagicMock()
        obj = MagicMock(id="obj-1", description="a", gate=False, status="ACTIVE")
        orch.get_active_objective.side_effect = [obj, None]
        orch.advance_objective.return_value = False
        cyber = MagicMock()

        async def baseline(*a, **k):
            order.append("baseline")
            return ""

        async def run_objective(**k):
            order.append("llm")
            return ObjectiveReport("obj-1", "completed", summary="ok")

        cyber.run_baseline_scan.side_effect = baseline
        cyber.run_objective.side_effect = run_objective
        memory = MagicMock()
        memory.get_findings.return_value = []
        loop = AgentLoop(MagicMock(), MagicMock(), memory, MagicMock(), MagicMock(), orchestrator=orch)
        loop.set_cyber_agent(cyber)
        asyncio.run(loop._run_with_cyber_agent(MagicMock(), "e", "localhost", "domain", "", 0.0))
        self.assertEqual(order, ["baseline", "llm"])
        self.assertEqual(cyber.run_baseline_scan.call_count, 1)

    def test_gated_first_objective_waits_for_gate_before_scanning(self):
        orch = MagicMock()
        orch.get_active_objective.side_effect = [MagicMock(id="o", description="a", gate=True, status="PENDING")]
        cyber = MagicMock()
        memory = MagicMock()
        memory.get_findings.return_value = []
        loop = AgentLoop(MagicMock(), MagicMock(), memory, MagicMock(), MagicMock(), orchestrator=orch)
        loop.set_cyber_agent(cyber)
        asyncio.run(loop._run_with_cyber_agent(MagicMock(), "e", "localhost", "domain", "", 0.0))
        cyber.run_baseline_scan.assert_not_called()


if __name__ == "__main__":
    unittest.main()
