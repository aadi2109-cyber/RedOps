"""Step 4 of the extensibility plan: the operator chooses the context budget.

Limits come from the model profile; the plan shows (and its digest covers) the budget; a running
engagement can change it, from its next iteration, with an audit record; the CLI has a flag.
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest import mock

from typer.testing import CliRunner

from redops.config.settings import Settings
from redops.core import context_control
from redops.llm.model_profile import BUDGET_FLOOR, clamp_budget, context_limits, effective_profile
from redops.tui import bridge as B


# ── limits ─────────────────────────────────────────────────────────────────

class TestLimits(unittest.TestCase):
    def test_a_large_window_allows_a_large_budget_and_the_automatic_one_stays_capped(self):
        lim = context_limits(NS(cloud_model="claude-sonnet-4-6", llm_cloud_fallback_policy="fail"))
        self.assertEqual((lim.window, lim.source, lim.floor), (1_000_000, "table", BUDGET_FLOOR))
        self.assertEqual(lim.ceiling, 1_000_000 - 1200 - 1500 - 100_000)
        self.assertEqual(lim.default, 32_000)

    def test_a_small_local_window_squeezes_the_range(self):
        lim = context_limits(NS(cloud_model="", llm_cloud_fallback_policy="warn_and_fallback",
                                local_reasoning_model="llama3.1", local_context_tokens=4096))
        self.assertLessEqual(lim.ceiling, 4096)
        self.assertLessEqual(lim.floor, lim.ceiling)
        self.assertLessEqual(lim.default, lim.ceiling)

    def test_the_default_setup_is_limited_by_the_local_fallback_and_says_so(self):
        # cloud model unknown (8192) + local fallback allowed (4096 by default): the prompt must fit the smaller
        lim = context_limits(Settings())
        self.assertEqual((lim.window, lim.limited_by), (4096, "the local fallback model"))
        self.assertEqual(lim.floor, lim.ceiling)
        fixed = context_limits(Settings(llm_cloud_fallback_policy="fail"))
        self.assertEqual((fixed.window, fixed.limited_by), (8192, "the model"))

    def test_fallback_to_local_uses_the_smaller_window(self):
        both = NS(cloud_model="claude-sonnet-4-6", llm_cloud_fallback_policy="warn_and_fallback",
                  local_reasoning_model="llama3.1", local_context_tokens=8192)
        self.assertEqual(effective_profile(both).context_window, 8192)
        cloud_only = NS(cloud_model="claude-sonnet-4-6", llm_cloud_fallback_policy="fail")
        self.assertEqual(effective_profile(cloud_only).context_window, 1_000_000)

    def test_clamp_keeps_a_number_inside_the_range(self):
        lim = context_limits(NS(cloud_model="claude-sonnet-4-5", llm_cloud_fallback_policy="fail"))
        self.assertEqual(clamp_budget(10, lim), lim.floor)
        self.assertEqual(clamp_budget(10**9, lim), lim.ceiling)
        self.assertEqual(clamp_budget(50_000, lim), 50_000)


class TestRegistry(unittest.TestCase):
    def test_override_is_per_engagement_and_can_be_cleared(self):
        context_control.set_override("e1", 5000)
        self.addCleanup(context_control.clear_override, "e1")
        self.assertEqual(context_control.get_override("e1"), 5000)
        self.assertIsNone(context_control.get_override("e2"))
        context_control.clear_override("e1")
        self.assertIsNone(context_control.get_override("e1"))


# ── the bridge ─────────────────────────────────────────────────────────────

def _settings(d: str, **extra) -> Settings:
    s = Settings(database_path=f"{d}/e.sqlite3", operator_log_path=f"{d}/op.jsonl", reports_dir=f"{d}/engagements",
                 cloud_model="claude-sonnet-4-6", llm_cloud_fallback_policy="fail", **extra)
    s.memory.sqlite_path = f"{d}/k.db"
    return s


class BridgeCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = self.tmp.name
        self.scope = Path(self.d) / "scope.yaml"
        self.scope.write_text("domains: [app.test]\nallowed_ports: [80, 443]\n")
        self.addCleanup(lambda: os.environ.pop("REDOPS_CONTEXT_BUDGET_TOKENS", None))
        for target in ("redops.tui.bridge._settings", "redops.config.get_settings", "redops.runtime.get_settings"):
            p = mock.patch(target, side_effect=lambda: _settings(self.d))
            p.start()
            self.addCleanup(p.stop)
        mock.patch("redops.config.get_settings.cache_clear", create=True).start()
        self.addCleanup(mock.patch.stopall)
        self.finished = threading.Event()

        def write(obj):
            if obj.get("push") == "run_finished":
                self.finished.set()
        self.bridge = B.Bridge(write, run_fn=self.run_fn)
        self.release = threading.Event()
        self.started = threading.Event()

    def run_fn(self, **kw):
        self.started.set()
        self.release.wait(10)
        return {"status": "complete", "total_findings": 0, "duration_seconds": 0.1, "incomplete_runs": []}

    def plan(self, **kw):
        return self.bridge.m_plan(target="app.test", scope=str(self.scope), **kw)

    def start(self, **kw):
        p = self.plan(**kw)
        eid = self.bridge.m_start(p["digest"], confirmed=True)["engagement_id"]
        self.assertTrue(self.started.wait(10))
        self.addCleanup(self.finish)
        return p, eid

    def finish(self):
        self.release.set()
        self.finished.wait(10)


class TestBridgeBudget(BridgeCase):
    def test_limits_are_those_of_the_configured_model(self):
        lim = self.bridge.m_context_limits()
        self.assertEqual((lim["model"], lim["window"]), ("claude-sonnet-4-6", 1_000_000))
        self.assertGreater(lim["ceiling"], lim["floor"])

    def test_the_plan_shows_the_automatic_budget_when_nothing_was_chosen(self):
        p = self.plan()
        self.assertIsNone(p["plan"]["context"]["override"])
        self.assertEqual(p["plan"]["context"]["budget_tokens"], 32_000)
        self.assertIn("context budget   : 32,000 tokens (automatic;", p["text"])
        self.assertNotIn("REDOPS_CONTEXT_BUDGET_TOKENS", os.environ)

    def test_a_chosen_budget_is_in_the_plan_and_changes_its_digest(self):
        auto = self.plan()
        chosen = self.plan(context_budget=24_000)
        ctx = chosen["plan"]["context"]
        self.assertEqual((ctx["override"], ctx["budget_tokens"]), (24_000, 24_000))
        self.assertIn("24,000 tokens (operator setting;", chosen["text"])
        self.assertNotEqual(auto["digest"], chosen["digest"])

    def test_a_budget_the_window_cannot_hold_is_clamped_in_the_plan(self):
        ceiling = self.bridge.m_context_limits()["ceiling"]
        p = self.plan(context_budget=10**9)
        self.assertEqual(p["plan"]["context"]["budget_tokens"], ceiling)

    def test_choosing_automatic_again_clears_an_earlier_choice(self):
        self.plan(context_budget=24_000)
        self.assertEqual(os.environ["REDOPS_CONTEXT_BUDGET_TOKENS"], "24000")
        self.plan()
        self.assertNotIn("REDOPS_CONTEXT_BUDGET_TOKENS", os.environ)

    def test_nonsense_is_refused(self):
        for bad in (0, -5, "lots", True):
            with self.assertRaisesRegex(ValueError, "positive number"):
                self.plan(context_budget=bad)

    def test_start_runs_with_the_budget_the_operator_confirmed_even_if_another_plan_came_between(self):
        p = self.plan(context_budget=24_000)
        self.plan(context_budget=5_000)   # a second plan changes the process-wide value...
        # ...so the first plan's digest no longer matches what a run would recompute, unless start re-applies it
        eid = self.bridge.m_start(p["digest"], confirmed=True)["engagement_id"]
        self.addCleanup(self.finish)
        self.assertEqual(self.bridge.runs[eid].context_budget, 24_000)
        self.assertEqual(os.environ["REDOPS_CONTEXT_BUDGET_TOKENS"], "24000")


class TestChangeWhileRunning(BridgeCase):
    def test_a_running_engagement_takes_a_new_budget_and_it_is_audited(self):
        _, eid = self.start(context_budget=24_000)
        r = self.bridge.m_set_context_budget(eid, 50_000)
        self.assertEqual((r["tokens"], r["previous"], r["clamped"]), (50_000, 24_000, False))
        self.assertEqual(context_control.get_override(eid), 50_000)
        self.assertEqual(self.bridge.m_snapshot(eid)["context_budget"], 50_000)
        events = [json.loads(line) for line in Path(f"{self.d}/op.jsonl").read_text().splitlines()]
        changed = [e for e in events if e["event"] == "context_budget_changed"]
        self.assertEqual(len(changed), 1)
        self.assertEqual((changed[0]["engagement_id"], changed[0]["old_budget"], changed[0]["new_budget"]),
                         (eid, 24_000, 50_000))

    def test_a_number_beyond_the_window_is_clamped_and_says_so(self):
        _, eid = self.start()
        r = self.bridge.m_set_context_budget(eid, 10**9)
        self.assertTrue(r["clamped"])
        self.assertEqual(r["tokens"], r["ceiling"])

    def test_only_a_running_engagement_can_change(self):
        with self.assertRaisesRegex(ValueError, "while an engagement is running"):
            self.bridge.m_set_context_budget("eng-nope", 5000)
        _, eid = self.start()
        with self.assertRaisesRegex(ValueError, "positive number"):
            self.bridge.m_set_context_budget(eid, 0)

    def test_the_change_is_forgotten_when_the_run_ends(self):
        _, eid = self.start()
        self.bridge.m_set_context_budget(eid, 9000)
        self.release.set()
        self.assertTrue(self.finished.wait(10))
        self.assertIsNone(context_control.get_override(eid))


# ── the agent reads it ─────────────────────────────────────────────────────

class TestAgentReadsTheLiveBudget(unittest.TestCase):
    def test_context_budget_prefers_the_live_override_over_the_setting(self):
        from redops.core.cyber_agent import CyberAgent
        settings = NS(cloud_model="claude-sonnet-4-6", llm_cloud_fallback_policy="fail", context_budget_tokens=3000)
        agent = CyberAgent(mock.MagicMock(), mock.MagicMock(), mock.MagicMock(), mock.MagicMock(), mock.MagicMock(),
                           settings)
        args = ("goal", "objective", "", "domain", "")
        self.assertEqual(agent._context_budget(*args, "e-live").tokens, 3000)
        context_control.set_override("e-live", 7000)
        self.addCleanup(context_control.clear_override, "e-live")
        self.assertEqual(agent._context_budget(*args, "e-live").tokens, 7000)
        self.assertEqual(agent._context_budget(*args, "someone-else").tokens, 3000)


# ── the CLI ────────────────────────────────────────────────────────────────

class TestCli(unittest.TestCase):
    def test_context_budget_flag_reaches_the_plan(self):
        from redops.main import app
        with tempfile.TemporaryDirectory() as d:
            scope = Path(d) / "scope.yaml"
            scope.write_text("domains: [app.test]\n")
            self.addCleanup(lambda: os.environ.pop("REDOPS_CONTEXT_BUDGET_TOKENS", None))
            self.addCleanup(__import__("redops.config", fromlist=["get_settings"]).get_settings.cache_clear)
            self.addCleanup(os.environ.pop, "REDOPS_LLM_CLOUD_FALLBACK_POLICY", None)
            os.environ["REDOPS_LLM_CLOUD_FALLBACK_POLICY"] = "fail"
            os.environ["REDOPS_CLOUD_MODEL"] = "claude-sonnet-4-6"
            self.addCleanup(os.environ.pop, "REDOPS_CLOUD_MODEL", None)
            res = CliRunner().invoke(app, ["plan", "--target", "app.test", "--scope", str(scope), "--json",
                                           "--context-budget", "12345"])
            self.assertEqual(res.exit_code, 0, res.output)
            ctx = json.loads(res.output[res.output.index("{"):])["context"]
            self.assertEqual((ctx["override"], ctx["budget_tokens"]), (12345, 12345))

    def test_a_non_positive_budget_is_refused(self):
        from redops.main import app
        with tempfile.TemporaryDirectory() as d:
            scope = Path(d) / "scope.yaml"
            scope.write_text("domains: [app.test]\n")
            res = CliRunner().invoke(app, ["plan", "--target", "app.test", "--scope", str(scope),
                                           "--context-budget", "0"])
            self.assertEqual(res.exit_code, 2)


if __name__ == "__main__":
    unittest.main()
