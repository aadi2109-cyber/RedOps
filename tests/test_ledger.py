"""Tests for audit-ledger wiring (T4).

Every tool run must produce exactly one `tool_operation` record and one
`evidence_linked` record, correlated by operation_id, with the produced fact
ids, the selection rationale, and redacted options. Policy blocks are logged too.
"""
from __future__ import annotations

import asyncio
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.core.event_bus import EventBus
from redops.core.execution_engine import ExecutionEngine
from redops.core.memory_manager import MemoryManager
from redops.core.planner import Task
from redops.core.policy import GateKeeper
from redops.core.scope_gate import ScopeDefinition, ScopeGate
from redops.kernel.ledger import Ledger


class _Runbook:
    opsec_level = "NORMAL"


class _FakeFinding:
    def __init__(self, fid):
        self.type = "subdomain"
        self.finding_id = fid
        self.value = "sub.example.com"


class _FakeAdapter:
    name = "fake_subfinder"
    timeout_seconds = 5

    def prepare(self): pass
    def execute(self, target, options):
        return subprocess.CompletedProcess(args=[], returncode=0, stdout="sub.example.com", stderr="")
    def capture_stdout(self, proc): return proc.stdout
    def capture_stderr(self, proc): return proc.stderr
    def parse(self, raw): return [{"subdomain": raw.strip()}] if raw.strip() else []
    def normalize(self, parsed): return parsed
    def produce_findings(self, normed, engagement_id):
        return [_FakeFinding("fact-1")] if normed else []
    def cleanup(self): pass


class _FakeRegistry:
    def __init__(self, adapter): self._adapter = adapter
    def resolve(self, capability, target_type=None, opsec=None): return self._adapter


def _read_ledger(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


class TestLedgerToolOperation(unittest.TestCase):
    def setUp(self):
        EventBus.reset()
        self.bus = EventBus.get_instance()
        self.tmp = tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False)
        self.tmp.close()
        self.ledger = Ledger(self.tmp.name)
        self.engine = ExecutionEngine(
            ScopeGate(ScopeDefinition(domains=["example.com"]), enforce_ports=False),
            _FakeRegistry(_FakeAdapter()), self.bus, runbook=_Runbook(),
            memory_manager=MemoryManager(":memory:"),
            gatekeeper=GateKeeper(self.bus), ledger=self.ledger,
        )

    def tearDown(self):
        Path(self.tmp.name).unlink(missing_ok=True)

    def test_one_operation_and_evidence_link_per_run(self):
        task = Task(capability="subdomain_enum", target="example.com", phase="recon",
                    engagement_id="eng-1", options={"token": "secret123", "depth": 2},
                    rationale="CyberAgent selected subdomain_enum")
        result = asyncio.run(self.engine.execute_task(task))
        self.assertEqual(result.status, "success")

        rows = _read_ledger(self.tmp.name)
        ops = [r for r in rows if r["event"] == "tool_operation"]
        links = [r for r in rows if r["event"] == "evidence_linked"]
        self.assertEqual(len(ops), 1)
        self.assertEqual(len(links), 1)

        op, link = ops[0], links[0]
        self.assertEqual(op["operation_id"], link["operation_id"])   # correlated
        self.assertEqual(op["capability"], "subdomain_enum")
        self.assertEqual(op["rationale"], "CyberAgent selected subdomain_enum")
        self.assertEqual(link["fact_ids"], ["fact-1"])               # provenance
        self.assertEqual(op["options"]["token"], "[redacted]")       # secret redaction
        self.assertEqual(op["options"]["depth"], 2)


class TestLedgerPolicyBlock(unittest.TestCase):
    def test_gate_block_is_logged(self):
        EventBus.reset()
        bus = EventBus.get_instance()
        tmp = tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False)
        tmp.close()
        try:
            ledger = Ledger(tmp.name)
            mem = MemoryManager(":memory:")
            mem.record_capability_run("web_param_discovery", "eng-1", status="success")
            engine = ExecutionEngine(
                ScopeGate(ScopeDefinition(domains=["example.com"]), enforce_ports=False),
                _FakeRegistry(_FakeAdapter()), bus, runbook=_Runbook(),
                memory_manager=mem, gatekeeper=GateKeeper(bus), ledger=ledger,
            )
            task = Task(capability="exploitation", target="example.com",
                        phase="exploitation", engagement_id="eng-1",
                        options={"port": 80, "path": "/"})
            result = asyncio.run(engine.execute_task(task))
            self.assertEqual(result.status, "gate_blocked")
            rows = _read_ledger(tmp.name)
            self.assertTrue(any(r["event"] == "gate_decision" and r["status"] == "required" for r in rows))
            self.assertTrue(any(r["event"] == "policy_blocked" and r["code"] == "gate_blocked" for r in rows))
            # A blocked task never ran a tool.
            self.assertFalse(any(r["event"] == "tool_operation" for r in rows))
        finally:
            Path(tmp.name).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
