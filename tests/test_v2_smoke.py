"""Smoke tests for RedOps v0.2 architecture."""
from __future__ import annotations

import asyncio
import unittest
from datetime import datetime, timezone
from unittest.mock import MagicMock

import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))


class TestEvents(unittest.TestCase):
    def test_event_construction(self):
        from redops.core.events import Event, FINDING_CREATED
        e = Event(type=FINDING_CREATED, engagement_id="eng-1", publisher="test", payload={"x": 1})
        self.assertEqual(e.type, FINDING_CREATED)
        self.assertIsNotNone(e.id)
        self.assertIsInstance(e.timestamp, datetime)

    def test_all_constants_are_strings(self):
        from redops.core import events
        constants = [v for k, v in vars(events).items() if k.isupper() and isinstance(v, str)]
        self.assertGreater(len(constants), 10)


class TestEventBus(unittest.TestCase):
    def setUp(self):
        from redops.core.event_bus import EventBus
        EventBus.reset()
        self.bus = EventBus.get_instance()

    def test_subscribe_and_publish(self):
        from redops.core.events import Event, FINDING_CREATED
        received = []
        self.bus.subscribe(FINDING_CREATED, lambda e: received.append(e))
        evt = Event(type=FINDING_CREATED, engagement_id="eng-1", publisher="test", payload={})
        self.bus.publish(evt)
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0].type, FINDING_CREATED)

    def test_unsubscribe(self):
        from redops.core.events import Event, FINDING_CREATED
        received = []
        handler = lambda e: received.append(e)
        self.bus.subscribe(FINDING_CREATED, handler)
        self.bus.unsubscribe(FINDING_CREATED, handler)
        self.bus.publish(Event(type=FINDING_CREATED, engagement_id="eng-1", publisher="test", payload={}))
        self.assertEqual(len(received), 0)

    def test_singleton(self):
        from redops.core.event_bus import EventBus
        b1 = EventBus.get_instance()
        b2 = EventBus.get_instance()
        self.assertIs(b1, b2)


class TestScopeGate(unittest.TestCase):
    def _make_gate(self):
        from redops.core.scope_gate import ScopeDefinition, ScopeGate
        scope = ScopeDefinition(
            cidr_ranges=["127.0.0.0/8"],
            domains=["example.com"],
            allowed_ports=[80, 443],
        )
        return ScopeGate(scope, enforce_ports=True)

    def test_allowed_domain(self):
        gate = self._make_gate()
        self.assertTrue(gate.check("example.com"))

    def test_allowed_subdomain(self):
        gate = self._make_gate()
        self.assertTrue(gate.check("sub.example.com"))

    def test_allowed_ip(self):
        gate = self._make_gate()
        self.assertTrue(gate.check("127.0.0.1"))

    def test_blocked_out_of_scope(self):
        from redops.core.scope_gate import ScopeViolation
        gate = self._make_gate()
        with self.assertRaises(ScopeViolation):
            gate.check("evil.com")

    def test_blocked_denied_port(self):
        from redops.core.scope_gate import ScopeViolation
        gate = self._make_gate()
        with self.assertRaises(ScopeViolation):
            gate.check("example.com", port=22)

    def test_scope_rejected_event_published(self):
        from redops.core.event_bus import EventBus
        from redops.core.events import SCOPE_REJECTED
        from redops.core.scope_gate import ScopeDefinition, ScopeGate, ScopeViolation
        EventBus.reset()
        bus = EventBus.get_instance()
        rejected = []
        bus.subscribe(SCOPE_REJECTED, lambda e: rejected.append(e))
        scope = ScopeDefinition(domains=["example.com"])
        gate = ScopeGate(scope, enforce_ports=False, event_bus=bus)
        with self.assertRaises(ScopeViolation):
            gate.check("evil.com")
        self.assertEqual(len(rejected), 1)


class TestLLMRouter(unittest.TestCase):
    def _make_router(self):
        from redops.core.llm_router import LLMRouter
        settings = MagicMock()
        settings.local_reasoning_model = "dolphin-mistral"
        settings.cloud_model = "claude-sonnet-4-6"
        settings.llm.routing.default_fallback = "use_local"
        return LLMRouter(settings)

    def test_privacy_required_routes_local(self):
        from redops.core.llm_router import RoutingRequest
        router = self._make_router()
        req = RoutingRequest("summarize", 100, "PUBLIC", "FAST", "LOW", privacy_required=True, caller="test")
        decision = router.route(req)
        self.assertEqual(decision.route, "LOCAL")

    def test_confidential_routes_local(self):
        from redops.core.llm_router import RoutingRequest
        router = self._make_router()
        req = RoutingRequest("summarize", 100, "CONFIDENTIAL", "FAST", "HIGH", privacy_required=False, caller="test")
        decision = router.route(req)
        self.assertEqual(decision.route, "LOCAL")

    def test_high_complexity_routes_cloud(self):
        from redops.core.llm_router import RoutingRequest
        router = self._make_router()
        req = RoutingRequest("orchestrate", 100, "PUBLIC", "FAST", "HIGH", privacy_required=False, caller="test")
        decision = router.route(req)
        self.assertEqual(decision.route, "CLOUD")

    def test_large_prompt_routes_cloud(self):
        from redops.core.llm_router import RoutingRequest
        router = self._make_router()
        req = RoutingRequest("summarize", 9000, "PUBLIC", "FAST", "LOW", privacy_required=False, caller="test")
        decision = router.route(req)
        self.assertEqual(decision.route, "CLOUD")

    def test_default_routes_local(self):
        from redops.core.llm_router import RoutingRequest
        router = self._make_router()
        req = RoutingRequest("summarize", 100, "PUBLIC", "FAST", "LOW", privacy_required=False, caller="test")
        decision = router.route(req)
        self.assertEqual(decision.route, "LOCAL")

    def test_payload_generation_routes_local(self):
        from redops.core.llm_router import RoutingRequest
        router = self._make_router()
        req = RoutingRequest("payload_generation", 100, "PUBLIC", "FAST", "HIGH", privacy_required=False, caller="test")
        decision = router.route(req)
        self.assertEqual(decision.route, "LOCAL")


class TestMockProvider(unittest.TestCase):
    def test_raises_on_missing_fixture(self):
        from redops.llm.mock_provider import MockProvider, MockFixtureMissing
        p = MockProvider()
        with self.assertRaises(MockFixtureMissing):
            from redops.llm.base import CompletionOptions
            p.complete("hello world", "summarize_recon", CompletionOptions())

    def test_returns_fixture_when_present(self):
        import hashlib
        from redops.llm.mock_provider import MockProvider
        from redops.llm.base import CompletionOptions
        prompt = "hello world"
        h = hashlib.sha256(prompt.encode()).hexdigest()[:8]
        p = MockProvider(fixtures={("summarize_recon", h): '{"result": "ok"}'})
        result = p.complete(prompt, "summarize_recon", CompletionOptions())
        self.assertEqual(result.text, '{"result": "ok"}')
        self.assertEqual(result.provider, "mock")


class TestExecutionGraph(unittest.TestCase):
    def test_add_and_get_node(self):
        from redops.core.execution_graph import ExecutionGraph, GraphNode
        g = ExecutionGraph()
        node = GraphNode(phase="recon", target="example.com")
        g.add_node(node)
        self.assertIs(g.get_node(node.id), node)

    def test_update_status(self):
        from redops.core.execution_graph import ExecutionGraph, GraphNode
        g = ExecutionGraph()
        node = GraphNode(phase="recon", target="example.com")
        g.add_node(node)
        g.update_status(node.id, "COMPLETE")
        self.assertEqual(g.get_node(node.id).status, "COMPLETE")
        self.assertIsNotNone(g.get_node(node.id).completed_at)

    def test_is_complete(self):
        from redops.core.execution_graph import ExecutionGraph, GraphNode
        g = ExecutionGraph()
        n1 = GraphNode(phase="recon", target="t")
        n2 = GraphNode(phase="scanning", target="t")
        g.add_node(n1)
        g.add_node(n2)
        self.assertFalse(g.is_complete())
        g.update_status(n1.id, "COMPLETE")
        g.update_status(n2.id, "SKIPPED")
        self.assertTrue(g.is_complete())

    def test_get_pending_nodes(self):
        from redops.core.execution_graph import ExecutionGraph, GraphNode
        g = ExecutionGraph()
        n = GraphNode(phase="recon", target="t")
        g.add_node(n)
        self.assertEqual(len(g.get_pending_nodes()), 1)
        g.update_status(n.id, "COMPLETE")
        self.assertEqual(len(g.get_pending_nodes()), 0)


class TestMemoryManager(unittest.TestCase):
    def setUp(self):
        from redops.core.memory_manager import MemoryManager
        self.mm = MemoryManager(db_path=":memory:")

    def test_write_and_get_finding(self):
        self.mm.write_finding({"finding_id": "f1", "phase": "recon", "title": "sub.example.com"})
        findings = self.mm.get_findings(phase="recon")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["title"], "sub.example.com")

    def test_write_operator_note(self):
        self.mm.write_operator_note("Checked manually")

    def test_phase_summary(self):
        self.mm.update_phase_summary("recon", "Found 5 subdomains")
        ctx = self.mm.get_planning_context()
        self.assertIn("recon", ctx.text)

    def test_operational_flush(self):
        from redops.core.memory_manager import Observation
        obs = Observation(source="tool", content={"x": 1}, timestamp=datetime.now(timezone.utc), phase="recon")
        self.mm.write_observation(obs)
        flushed = self.mm.flush_operational()
        self.assertEqual(len(flushed), 1)
        self.assertEqual(len(self.mm.flush_operational()), 0)

    def test_snapshot(self):
        snap = self.mm.get_snapshot()
        self.assertIsInstance(snap.phase_summaries, dict)


class TestPluginRegistry(unittest.TestCase):
    def test_register_and_resolve_by_capability(self):
        from redops.core.plugin_registry import PluginRegistry, ToolMetadata

        class FakeTool:
            name = "fake"

        registry = PluginRegistry()
        meta = ToolMetadata(
            tool_id="fake", binary_name="fake", binary_version="1.0",
            capabilities=["subdomain_enum"], supported_phases=["recon"],
            input_types=["domain"], output_schema="", requirements=[],
            estimated_runtime_s=10, risk_level="LOW", required_privileges="none",
        )
        registry.register(FakeTool, meta)
        results = registry.get_by_capability("subdomain_enum", "recon")
        self.assertIn(FakeTool, results)

    def test_subfinder_registered(self):
        from redops.core.plugin_registry import PluginRegistry
        import redops.adapters.recon.subfinder  # trigger registration
        registry = PluginRegistry.get_instance()
        self.assertIsNotNone(registry.get_by_tool_id("subfinder"))


class TestCostTracker(unittest.TestCase):
    def test_record_and_summary(self):
        from redops.core.cost_tracker import CostTracker, LLMCallRecord
        tracker = CostTracker(":memory:")
        rec = LLMCallRecord(
            engagement_id="eng-1", phase="recon", task_type="summarize_recon",
            provider="ollama", model="dolphin-mistral",
            prompt_tokens=100, completion_tokens=50, total_tokens=150,
            latency_ms=200, estimated_cost_usd=0.0, routing_reason="default",
        )
        tracker.record(rec)
        summary = tracker.get_engagement_total("eng-1")
        self.assertEqual(summary.total_calls, 1)
        self.assertEqual(summary.total_tokens, 150)
        self.assertEqual(summary.local_calls, 1)
        self.assertEqual(summary.cloud_calls, 0)


class TestPromptManager(unittest.TestCase):
    def test_loads_summarize_surface(self):
        from redops.prompts.manager import PromptManager
        import pathlib
        pm = PromptManager(pathlib.Path(__file__).parent.parent / "redops" / "prompts")
        tmpl = pm.load("summarize_surface")
        self.assertEqual(tmpl.phase, "recon")
        self.assertIn("{target}", tmpl.template)

    def test_render(self):
        from redops.prompts.manager import PromptManager
        import pathlib
        pm = PromptManager(pathlib.Path(__file__).parent.parent / "redops" / "prompts")
        tmpl = pm.load("summarize_surface")
        rendered = pm.render(tmpl, {"target": "example.com", "findings_json": "[]", "domain_count": "3", "live_host_count": "2"})
        self.assertIn("example.com", rendered)

    def test_validate_valid_json(self):
        from redops.prompts.manager import PromptManager
        pm = PromptManager()
        result = pm.validate_output('{"attack_surface_size": "small"}', "recon_summary")
        self.assertTrue(result.valid)

    def test_validate_invalid_json(self):
        from redops.prompts.manager import PromptManager
        pm = PromptManager()
        result = pm.validate_output("not json", "recon_summary")
        self.assertFalse(result.valid)


class TestAdapterLifecycle(unittest.TestCase):
    def test_subfinder_adapter_prepare(self):
        from redops.adapters.recon.subfinder import SubfinderAdapter
        adapter = SubfinderAdapter()
        adapter.prepare()  # should not raise even if binary missing

    # subfinder is a manifest-driven adapter (redops/tools/subfinder.yaml): its intermediate
    # records are generic, so these tests check what comes out of parse -> normalize -> findings.
    def test_subfinder_parse(self):
        from redops.adapters.recon.subfinder import SubfinderAdapter
        adapter = SubfinderAdapter()
        parsed = adapter.parse("sub1.example.com\nsub2.example.com\n")
        self.assertEqual(len(parsed), 2)
        self.assertEqual(adapter.normalize(parsed)[0]["target"], "sub1.example.com")

    def test_subfinder_normalize(self):
        from redops.adapters.recon.subfinder import SubfinderAdapter
        adapter = SubfinderAdapter()
        normalized = adapter.normalize(adapter.parse("Sub.Example.com"))
        self.assertEqual(normalized[0]["type"], "subdomain")
        self.assertEqual(normalized[0]["evidence"]["value"], "sub.example.com")

    def test_subfinder_produce_findings(self):
        from redops.adapters.recon.subfinder import SubfinderAdapter
        from redops.models.finding import Finding
        adapter = SubfinderAdapter()
        findings = adapter.produce_findings(adapter.normalize(adapter.parse("sub.example.com")), "eng-1")
        self.assertEqual(len(findings), 1)
        self.assertIsInstance(findings[0], Finding)
        self.assertEqual(findings[0].producing_tool, "subfinder")

    def test_no_scope_check_in_adapter(self):
        from redops.adapters.base import ToolAdapter
        self.assertFalse(hasattr(ToolAdapter, "_scope_check"))


class TestExecutionEngineScope(unittest.TestCase):
    def test_scope_blocked_returns_failed_result(self):
        from redops.core.execution_engine import ExecutionEngine
        from redops.core.scope_gate import ScopeDefinition, ScopeGate
        from redops.core.plugin_registry import PluginRegistry
        from redops.core.event_bus import EventBus
        from redops.core.planner import Task
        EventBus.reset()
        bus = EventBus.get_instance()
        scope = ScopeDefinition(domains=["example.com"])
        gate = ScopeGate(scope, enforce_ports=False)
        registry = PluginRegistry()
        engine = ExecutionEngine(gate, registry, bus)
        task = Task(capability="subdomain_enum", target="evil.com", phase="recon")
        result = asyncio.run(engine.execute_task(task))
        self.assertEqual(result.status, "scope_blocked")
        self.assertIn("evil.com", result.error or "")


class TestMigrateFindingSchema(unittest.TestCase):
    def test_callable_on_fresh_db(self):
        from redops.models.finding import migrate_finding_schema
        migrate_finding_schema(":memory:")


if __name__ == "__main__":
    unittest.main(verbosity=2)
