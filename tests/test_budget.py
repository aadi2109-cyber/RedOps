"""Ticket 05: engagement LLM budget enforced at the provider boundary."""
from __future__ import annotations

import asyncio
import sys, pathlib
import tempfile
import types
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.config.settings import CostTrackerConfig, Settings
from redops.core.budget import (
    BudgetedProvider, BudgetExceeded, BudgetPolicy, BudgetService,
)
from redops.core.cost_tracker import CostTracker
from redops.core.cyber_agent import CyberAgent
from redops.core.event_bus import EventBus
from redops.core.events import ALL_EVENT_TYPES, BUDGET_HALTED, BUDGET_WARNING, LLM_COMPLETED
from redops.core.llm_router import LLMRouter, RoutingDecision
from redops.llm.base import CompletionOptions, CompletionResult, LLMProvider
from redops.llm.openrouter_provider import OpenRouterProvider


class FakeProvider(LLMProvider):
    provider_name = "anthropic"
    available_models = ["claude-sonnet-4-6"]

    def __init__(self, ptok=1000, ctok=1000, fail=None):
        self.calls = 0
        self.ptok, self.ctok, self.fail = ptok, ctok, fail

    def complete(self, prompt, model, options):
        self.calls += 1
        if self.fail:
            raise self.fail
        return CompletionResult(text="x" * 30, prompt_tokens=self.ptok, completion_tokens=self.ctok,
                                model=model, provider=self.provider_name, latency_ms=5)

    def is_available(self):
        return True

    def estimate_cost(self, p, c, m):
        return 0.0


# claude-sonnet-4-6 = $0.003 in / $0.015 out per 1k tokens: a 1000/1000 call = $0.018.
MODEL = "claude-sonnet-4-6"
OPTS = CompletionOptions(max_tokens=100)


def _service(warn=0.03, halt=0.05, db=":memory:", bus=None, **kw):
    return BudgetService(CostTracker(db), BudgetPolicy(warn_at_usd=warn, halt_at_usd=halt, **kw), bus)


def _events(bus):
    seen = []
    for t in (LLM_COMPLETED, BUDGET_WARNING, BUDGET_HALTED):
        bus.subscribe(t, seen.append)
    return seen


class TestPricing(unittest.TestCase):
    def setUp(self):
        self.svc = _service()

    def test_local_is_free_and_not_cloud_spend(self):
        self.assertEqual(self.svc.price("ollama", "llama3", billable=False), (0.0, 0.0, True))

    def test_free_tier_and_known_and_unknown(self):
        self.assertEqual(self.svc.price("openrouter", "x/y:free", True), (0.0, 0.0, True))
        self.assertEqual(self.svc.price("anthropic", MODEL, True), (0.003, 0.015, True))
        u = self.svc.price("ollama", "gpt-oss:20b-cloud", True)
        self.assertEqual(u, (0.015, 0.015, False))  # conservative, never "free"

    def test_configured_price_overrides_unknown(self):
        svc = _service(model_prices=((("ollama", "gpt-oss:20b-cloud"), (0.001, 0.002)),))
        self.assertEqual(svc.price("ollama", "gpt-oss:20b-cloud", True), (0.001, 0.002, True))

    def test_local_cost_configurable(self):
        self.assertEqual(_service(local_usd_per_1k=0.001).price("ollama", "m", False)[0], 0.001)


class TestEnforcement(unittest.TestCase):
    def setUp(self):
        EventBus.reset()
        self.bus = EventBus.get_instance()
        self.events = _events(self.bus)
        self.svc = _service(bus=self.bus)
        self.svc.set_engagement("eng-1")
        self.inner = FakeProvider()
        self.prov = BudgetedProvider(self.inner, self.svc, billable=True, route="CLOUD")

    def test_warning_once_then_hard_halt_before_the_over_budget_call(self):
        self.prov.complete("p", MODEL, OPTS)          # $0.018
        self.assertEqual(self.svc.status()["warned"], False)
        self.prov.complete("p", MODEL, OPTS)          # $0.036 -> crosses warn $0.03
        self.prov.complete("p", MODEL, OPTS)          # $0.054 -> over halt $0.05
        warns = [e for e in self.events if e.type == BUDGET_WARNING]
        self.assertEqual(len(warns), 1)
        calls_before = self.inner.calls
        with self.assertRaises(BudgetExceeded) as cm:
            self.prov.complete("p", MODEL, OPTS)
        self.assertEqual(self.inner.calls, calls_before, "no provider call after the hard limit")
        self.assertEqual(cm.exception.engagement_id, "eng-1")
        halts = [e for e in self.events if e.type == BUDGET_HALTED]
        self.assertEqual(len(halts), 1)
        self.assertTrue(halts[0].payload["halted"])
        with self.assertRaises(BudgetExceeded):
            self.prov.complete("p", MODEL, OPTS)
        self.assertEqual(len([e for e in self.events if e.type == BUDGET_HALTED]), 1)
        st = self.svc.status()
        self.assertTrue(st["halted"])
        self.assertEqual(st["refused_calls"], 2)
        self.assertEqual(st["remaining_usd"], 0.0)
        self.assertIn("hard limit", st["halt_reason"])

    def test_worst_case_projection_refuses_a_call_that_would_cross(self):
        svc = _service(warn=0.001, halt=0.01)
        svc.set_engagement("e")
        prov = BudgetedProvider(self.inner, svc, True, "CLOUD")
        with self.assertRaises(BudgetExceeded):
            prov.complete("p", MODEL, CompletionOptions(max_tokens=2000))  # 2000*0.015/1k = $0.03
        self.assertEqual(self.inner.calls, 0)
        self.assertEqual(svc.spent(), 0.0)

    def test_each_call_recorded_exactly_once(self):
        self.prov.complete("p", MODEL, OPTS)
        self.prov.complete("p", MODEL, OPTS)
        t = self.svc.tracker.get_engagement_total("eng-1")
        self.assertEqual(t.total_calls, 2)
        self.assertAlmostEqual(t.total_cost_usd, 0.036, places=6)
        self.assertEqual(len([e for e in self.events if e.type == LLM_COMPLETED]), 2)

    def test_failed_call_recorded_once_at_zero_cost_and_reraised(self):
        prov = BudgetedProvider(FakeProvider(fail=RuntimeError("boom")), self.svc, True, "CLOUD")
        with self.assertRaises(RuntimeError):
            prov.complete("p", MODEL, OPTS)
        t = self.svc.tracker.get_engagement_total("eng-1")
        self.assertEqual((t.total_calls, t.total_cost_usd), (1, 0.0))
        done = [e for e in self.events if e.type == LLM_COMPLETED]
        self.assertEqual(done[-1].payload["error"], "RuntimeError: boom")   # the cause reaches the stream

    def test_a_successful_call_carries_no_error(self):
        self.prov.complete("p", MODEL, OPTS)
        done = [e for e in self.events if e.type == LLM_COMPLETED]
        self.assertNotIn("error", done[-1].payload)

    def test_missing_usage_is_charged_a_conservative_estimate(self):
        prov = BudgetedProvider(FakeProvider(ptok=0, ctok=0), self.svc, True, "CLOUD")
        prov.complete("a" * 3000, MODEL, OPTS)
        self.assertGreater(self.svc.spent(), 0.0)

    def test_unknown_model_cannot_be_free(self):
        prov = BudgetedProvider(FakeProvider(), self.svc, True, "CLOUD")
        prov.complete("p", "mystery-model", OPTS)
        self.assertAlmostEqual(self.svc.spent(), 0.03, places=6)  # 2000 tok * $0.015/1k

    def test_local_calls_never_count_or_block(self):
        prov = BudgetedProvider(FakeProvider(ptok=10**6, ctok=10**6), self.svc, False, "LOCAL")
        for _ in range(5):
            prov.complete("p", "llama3", OPTS)
        self.assertEqual(self.svc.spent(), 0.0)
        self.assertFalse(self.svc.halted())

    def test_budget_is_per_engagement(self):
        self.svc.set_engagement("eng-2")
        self.prov.complete("p", MODEL, OPTS)
        self.assertEqual(self.svc.spent("eng-1"), 0.0)
        self.assertGreater(self.svc.spent("eng-2"), 0.0)

    def test_budget_events_are_audited(self):
        self.assertIn(BUDGET_WARNING, ALL_EVENT_TYPES)
        self.assertIn(BUDGET_HALTED, ALL_EVENT_TYPES)


class TestPersistence(unittest.TestCase):
    def test_usage_survives_restart(self):
        with tempfile.TemporaryDirectory() as d:
            db = f"{d}/b.sqlite3"
            s1 = _service(db=db)
            s1.set_engagement("e")
            p = BudgetedProvider(FakeProvider(), s1, True, "CLOUD")
            for _ in range(3):
                p.complete("p", MODEL, OPTS)
            s1.close()
            s2 = _service(db=db)
            s2.set_engagement("e")
            self.assertTrue(s2.halted())
            with self.assertRaises(BudgetExceeded):
                BudgetedProvider(FakeProvider(), s2, True, "CLOUD").complete("p", MODEL, OPTS)
            s2.close()


class TestConfig(unittest.TestCase):
    def test_invalid_limits_fail_loudly(self):
        for kw in ({"halt_at_usd": 0}, {"halt_at_usd": 1, "warn_at_usd": 2}, {"warn_at_usd": -1}):
            with self.assertRaises(ValueError):
                CostTrackerConfig(**kw)
        with self.assertRaises(ValueError):
            BudgetPolicy(warn_at_usd=9, halt_at_usd=1)

    def test_stricter_of_the_two_configured_limits_wins(self):
        s = Settings(database_path=":memory:")
        s.cost_tracker.halt_at_usd = 10.0
        s.llm.routing.max_cloud_cost_per_engagement_usd = 2.0
        svc = BudgetService.from_settings(s)
        self.assertEqual(svc.policy.halt_at_usd, 2.0)
        self.assertLessEqual(svc.policy.warn_at_usd, 2.0)

    def test_configured_model_prices_are_used(self):
        s = Settings(database_path=":memory:")
        s.cost_tracker.model_prices = {"ollama:gpt-oss:20b-cloud": [0.001, 0.002]}
        svc = BudgetService.from_settings(s)
        self.assertEqual(svc.price("ollama", "gpt-oss:20b-cloud", True), (0.001, 0.002, True))


class TestRouterBoundary(unittest.TestCase):
    def _router(self, **kw):
        s = types.SimpleNamespace(cloud_provider="openrouter", openrouter_api_key="k",
                                  cloud_model="m", **kw)
        svc = _service(halt=0.05)
        svc.set_engagement("e")
        return LLMRouter(s, None, budget=svc), svc

    def test_every_route_returns_a_budgeted_provider(self):
        router, _ = self._router()
        for route in ("CLOUD", "LOCAL", "DECISION"):
            self.assertIsInstance(router.get_provider(route), BudgetedProvider)

    def test_cloud_billed_local_not(self):
        router, svc = self._router()
        res = CompletionResult("t", 1000, 1000, "m", "x", 1)
        with patch.object(OpenRouterProvider, "complete", return_value=res):
            router.get_provider("CLOUD").complete("p", "anthropic/claude-sonnet-4.5", OPTS)
        self.assertAlmostEqual(svc.spent(), 0.018, places=6)
        from redops.llm.ollama_provider import OllamaProvider
        with patch.object(OllamaProvider, "complete", return_value=res):
            router.get_provider("LOCAL").complete("p", "llama", OPTS)
        self.assertAlmostEqual(svc.spent(), 0.018, places=6)

    def test_halted_router_blocks_cloud_but_reports_halt(self):
        router, svc = self._router()
        res = CompletionResult("t", 3000, 3000, "m", "x", 1)
        with patch.object(OpenRouterProvider, "complete", return_value=res) as mc:
            router.get_provider("CLOUD").complete("p", "anthropic/claude-sonnet-4.5", OPTS)
            self.assertTrue(router.budget_halted())
            with self.assertRaises(BudgetExceeded):
                router.get_provider("CLOUD").complete("p", "anthropic/claude-sonnet-4.5", OPTS)
            self.assertEqual(mc.call_count, 1)

    def test_no_budget_means_plain_providers(self):
        router = LLMRouter(types.SimpleNamespace(cloud_provider="openrouter"), None)
        self.assertNotIsInstance(router.get_provider("CLOUD"), BudgetedProvider)
        self.assertFalse(router.budget_halted())


def _decision():
    return RoutingDecision(route="CLOUD", provider="ollama", model="m", reason="t",
                           estimated_cost_usd=0.0, fallback_strategy="USE_LOCAL", cache_eligible=False)


class TestCyberAgentBudget(unittest.TestCase):
    def test_agent_stops_immediately_and_reports_budget(self):
        router = MagicMock()
        router.budget_halted.return_value = False
        router.route.return_value = _decision()
        provider = MagicMock()
        provider.complete.side_effect = BudgetExceeded("e", 5.0, 5.0, "hard limit")
        router.get_provider.return_value = provider
        memory = MagicMock()
        memory.get_planning_context.return_value = MagicMock(text="c")
        agent = CyberAgent(router, MagicMock(), MagicMock(), memory, MagicMock(), MagicMock())
        report = asyncio.run(agent.run_objective(
            MagicMock(id="o", description="d", done_when="x"), types.SimpleNamespace(target="t"),
            "e", "t", "domain", "g"))
        self.assertEqual(provider.complete.call_count, 1, "no retries after a budget halt")
        self.assertEqual(report.status, "failed")
        self.assertIn("budget", report.summary)

    def test_agent_unavailable_once_halted(self):
        router = MagicMock()
        router.budget_halted.return_value = True
        router.route.return_value = _decision()
        agent = CyberAgent(router, MagicMock(), MagicMock(), MagicMock(), MagicMock(), MagicMock())
        self.assertFalse(agent.is_available())


if __name__ == "__main__":
    unittest.main()
