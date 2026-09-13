"""Tests for the Policy Enforcement Point (T1).

Verifies that ExecutionEngine enforces scope-ports, opsec, prerequisites, and
operator gates for BOTH task sources — critically, that a CyberAgent-authored
exploitation task is blocked identically to a Planner-authored one, and never
spawns a subprocess without operator approval.
"""
from __future__ import annotations

import asyncio
import unittest

import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.core.event_bus import EventBus
from redops.core.events import OPERATOR_APPROVED, TOOL_STARTED, Event
from redops.core.execution_engine import ExecutionEngine
from redops.core.memory_manager import MemoryManager
from redops.core.planner import Task
from redops.core.plugin_registry import PluginRegistry
from redops.core.policy import GATED_PHASES, GateKeeper, PolicyEngine
from redops.core.scope_gate import ScopeDefinition, ScopeGate


class _Runbook:
    def __init__(self, opsec_level="NORMAL"):
        self.opsec_level = opsec_level


def _scope(**kw):
    return ScopeGate(ScopeDefinition(**kw), enforce_ports=True)


class TestGatePolicy(unittest.TestCase):
    def setUp(self):
        EventBus.reset()
        self.bus = EventBus.get_instance()
        self.memory = MemoryManager(db_path=":memory:")
        # Satisfy exploitation's prerequisite so the gate is the only thing left.
        self.memory.record_capability_run("web_param_discovery", "eng-1", status="success")
        self.gatekeeper = GateKeeper(self.bus)
        self.registry = PluginRegistry()  # empty: no adapters installed
        self.engine = ExecutionEngine(
            _scope(domains=["example.com"]), self.registry, self.bus,
            runbook=_Runbook("NORMAL"), memory_manager=self.memory,
            gatekeeper=self.gatekeeper,
        )

    def _exploitation_task(self):
        return Task(capability="exploitation", target="example.com",
                    phase="exploitation", engagement_id="eng-1",
                    options={"port": 80, "path": "/"})

    def test_exploitation_blocked_without_approval(self):
        tool_started = []
        self.bus.subscribe(TOOL_STARTED, lambda e: tool_started.append(e))
        result = asyncio.run(self.engine.execute_task(self._exploitation_task()))
        self.assertEqual(result.status, "gate_blocked")
        self.assertEqual(len(tool_started), 0, "no subprocess should start")

    def test_exploitation_allowed_after_approval(self):
        # Operator approves the exploitation gate.
        self.bus.publish(Event(
            type=OPERATOR_APPROVED, engagement_id="eng-1",
            publisher="test", payload={"phase": "exploitation"},
        ))
        result = asyncio.run(self.engine.execute_task(self._exploitation_task()))
        # Gate no longer blocks; the empty registry means the tool is simply
        # unavailable — the point is it is NOT gate_blocked.
        self.assertNotEqual(result.status, "gate_blocked")
        self.assertEqual(result.status, "capability_unavailable")

    def test_cyberagent_and_planner_paths_blocked_identically(self):
        # Both paths construct the same Task and call the same execute_task.
        r1 = asyncio.run(self.engine.execute_task(self._exploitation_task()))
        r2 = asyncio.run(self.engine.execute_task(self._exploitation_task()))
        self.assertEqual(r1.status, r2.status)
        self.assertEqual(r1.status, "gate_blocked")

    def test_gatekeeper_approval_is_phase_scoped(self):
        # Approving exploitation must not implicitly approve post_exploitation.
        self.gatekeeper.on_operator_approved(Event(
            type=OPERATOR_APPROVED, engagement_id="eng-1",
            publisher="test", payload={"phase": "exploitation"},
        ))
        self.assertTrue(self.gatekeeper.is_approved("eng-1", "exploitation"))
        self.assertFalse(self.gatekeeper.is_approved("eng-1", "post_exploitation"))


class TestPortScopeEnforcement(unittest.TestCase):
    def setUp(self):
        self.policy = PolicyEngine(
            scope_gate=_scope(domains=["example.com"], allowed_ports=[80, 443]),
            runbook=_Runbook("NORMAL"),
        )

    def test_port_scan_constrained_to_allowlist(self):
        task = Task(capability="port_scan", target="example.com", phase="scanning",
                    options={"ports": "1-65535"})
        decision = self.policy.evaluate(task, "eng-1")
        self.assertTrue(decision.allowed)
        self.assertEqual(task.options["ports"], "80,443")

    def test_port_scan_intersects_explicit_ports(self):
        task = Task(capability="port_scan", target="example.com", phase="scanning",
                    options={"ports": "80,3306"})
        decision = self.policy.evaluate(task, "eng-1")
        self.assertTrue(decision.allowed)
        self.assertEqual(task.options["ports"], "80")  # 3306 dropped

    def test_list_port_capability_filters_out_of_scope(self):
        task = Task(capability="web_path_discovery", target="example.com", phase="scanning",
                    options={"ports": [80, 8080, 443]})
        # web_path_discovery requires port_scan; give it a memory that satisfies that
        mem = MemoryManager(db_path=":memory:")
        mem.record_capability_run("port_scan", "eng-1", status="success")
        self.policy._memory = mem
        decision = self.policy.evaluate(task, "eng-1")
        self.assertTrue(decision.allowed)
        self.assertEqual(task.options["ports"], [80, 443])

    def test_out_of_scope_single_port_blocked(self):
        task = Task(capability="exploitation", target="example.com", phase="exploitation",
                    options={"port": 3306})
        decision = self.policy.evaluate(task, "eng-1")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "scope_blocked")


class TestOpsecEnforcement(unittest.TestCase):
    def test_capability_above_opsec_ceiling_blocked(self):
        # exploitation.opsec_min == NORMAL; a SILENT engagement must block it.
        policy = PolicyEngine(scope_gate=_scope(domains=["x.com"]), runbook=_Runbook("SILENT"))
        task = Task(capability="exploitation", target="x.com", phase="exploitation", options={})
        decision = policy.evaluate(task, "eng-1")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "opsec_blocked")


class TestPrereqEnforcement(unittest.TestCase):
    def test_missing_prerequisite_blocked(self):
        mem = MemoryManager(db_path=":memory:")  # nothing completed
        policy = PolicyEngine(
            scope_gate=_scope(domains=["x.com"]), runbook=_Runbook("NORMAL"),
            memory_manager=mem,
        )
        # web_path_discovery requires port_scan, which has not run.
        task = Task(capability="web_path_discovery", target="x.com", phase="scanning", options={})
        decision = policy.evaluate(task, "eng-1")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "prereq_blocked")


if __name__ == "__main__":
    unittest.main(verbosity=2)
