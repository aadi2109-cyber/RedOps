"""Tests that runbook `gates` and `excluded_capabilities` are enforced at the
Policy Enforcement Point — including on the CyberAgent path, which bypasses the
Planner's own filtering.
"""
from __future__ import annotations

import unittest

import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.core.event_bus import EventBus
from redops.core.events import OPERATOR_APPROVED, Event
from redops.core.memory_manager import MemoryManager
from redops.core.planner import Task
from redops.core.policy import GateKeeper, PolicyEngine
from redops.core.scope_gate import ScopeDefinition, ScopeGate
from redops.runbooks.library import RUNBOOKS


class _Runbook:
    def __init__(self, opsec_level="NORMAL", gates=None, excluded=None, id="test"):
        self.id = id
        self.opsec_level = opsec_level
        self.gates = gates or []
        self.excluded_capabilities = excluded or []


def _mem_with(*completed):
    mem = MemoryManager(db_path=":memory:")
    for cap in completed:
        mem.record_capability_run(cap, "eng-1", status="success")
    return mem


def _scope():
    return ScopeGate(ScopeDefinition(domains=["x.com"]), enforce_ports=False)


class TestRunbookExclusions(unittest.TestCase):
    def test_excluded_capability_blocked(self):
        policy = PolicyEngine(
            scope_gate=_scope(),
            runbook=_Runbook(opsec_level="NORMAL", excluded=["web_vuln_scan"]),
            memory_manager=_mem_with("web_param_discovery"),
        )
        task = Task(capability="web_vuln_scan", target="x.com", phase="vuln_analysis", options={})
        decision = policy.evaluate(task, "eng-1")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "runbook_excluded")

    def test_real_api_audit_runbook_excludes_exploitation(self):
        # api-audit's phases=["recon","scanning","vuln_analysis"] don't include
        # "exploitation", so it's blocked by the phase check (no need for a
        # redundant excluded_capabilities entry duplicating what phases implies).
        policy = PolicyEngine(
            scope_gate=_scope(), runbook=RUNBOOKS["api-audit"],
            memory_manager=_mem_with("web_param_discovery"),
        )
        task = Task(capability="exploitation", target="x.com", phase="exploitation", options={})
        decision = policy.evaluate(task, "eng-1")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "phase_excluded")


class TestRunbookGates(unittest.TestCase):
    def setUp(self):
        EventBus.reset()
        self.bus = EventBus.get_instance()
        self.gk = GateKeeper(self.bus)
        self.policy = PolicyEngine(
            scope_gate=_scope(),
            runbook=_Runbook(opsec_level="NORMAL", gates=["vuln_analysis"]),
            memory_manager=_mem_with("web_param_discovery"),
            gatekeeper=self.gk,
        )

    def _task(self):
        return Task(capability="web_vuln_scan", target="x.com", phase="vuln_analysis", options={})

    def test_runbook_gated_phase_requires_approval(self):
        decision = self.policy.evaluate(self._task(), "eng-1")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "gate_required")

    def test_allowed_after_vuln_analysis_approval(self):
        self.bus.publish(Event(
            type=OPERATOR_APPROVED, engagement_id="eng-1",
            publisher="test", payload={"phase": "vuln_analysis"},
        ))
        decision = self.policy.evaluate(self._task(), "eng-1")
        self.assertTrue(decision.allowed)

    def test_gatekeeper_records_capability_phase(self):
        # Approval that names a capability resolves to that capability's phase.
        self.gk.on_operator_approved(Event(
            type=OPERATOR_APPROVED, engagement_id="eng-1",
            publisher="test", payload={"capability": "web_vuln_scan"},
        ))
        self.assertTrue(self.gk.is_approved("eng-1", "vuln_analysis"))


class TestPhaseEnforcement(unittest.TestCase):
    def test_capability_outside_runbook_phases_blocked(self):
        # web-surface declares no exploitation phase and doesn't list it in
        # excluded_capabilities — it must still be blocked by phase enforcement.
        policy = PolicyEngine(
            scope_gate=_scope(), runbook=RUNBOOKS["web-surface"],
            memory_manager=_mem_with("web_param_discovery"),
        )
        task = Task(capability="exploitation", target="x.com", phase="exploitation", options={})
        decision = policy.evaluate(task, "eng-1")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "phase_excluded")


class TestUrlTargetNormalization(unittest.TestCase):
    def test_url_reduced_to_host_for_adapter(self):
        from redops.core.execution_engine import ExecutionEngine as E
        self.assertEqual(E._exec_target("http://host.example.com:8080/api?x=1"), "host.example.com")
        self.assertEqual(E._exec_target("https://x.com/a/b"), "x.com")

    def test_non_url_targets_pass_through(self):
        from redops.core.execution_engine import ExecutionEngine as E
        self.assertEqual(E._exec_target("example.com"), "example.com")
        self.assertEqual(E._exec_target("10.0.0.5"), "10.0.0.5")
        self.assertEqual(E._exec_target("10.0.0.0/24"), "10.0.0.0/24")  # CIDR intact


if __name__ == "__main__":
    unittest.main(verbosity=2)
