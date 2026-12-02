"""Tests for CyberAgent's LLM tool-calling loop control flow."""
from __future__ import annotations

import asyncio
import json
import unittest
from unittest.mock import MagicMock

import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.core.cyber_agent import CyberAgent
from redops.core.execution_engine import TaskResult
from redops.core.llm_router import RoutingDecision


def _cloud_decision() -> RoutingDecision:
    return RoutingDecision(
        route="CLOUD", provider="ollama", model="gpt-oss:20b-cloud", reason="test",
        estimated_cost_usd=0.0, fallback_strategy="USE_LOCAL", cache_eligible=False,
    )


def _make_agent(router, memory=None, engine=None):
    memory = memory or MagicMock()
    memory.get_planning_context.return_value = MagicMock(text="no facts yet")
    memory.get_snapshot.return_value = MagicMock()
    engine = engine or MagicMock()
    planner = MagicMock()
    planner.make_task.return_value = MagicMock()
    return CyberAgent(router, planner, engine, memory, MagicMock(), MagicMock()), engine, memory


class TestCyberAgentRetry(unittest.TestCase):
    """Regression: a single bad/unparseable LLM response used to kill the
    whole objective immediately via an unconditional `break`. It should
    instead retry up to _MAX_CONSECUTIVE_FAILURES before giving up."""

    def test_recovers_from_transient_unparseable_response_then_succeeds(self):
        router = MagicMock()
        router.route.return_value = _cloud_decision()
        provider = MagicMock()
        # First call: garbage (unparseable). Second call: valid tool choice. Third: done.
        provider.complete.side_effect = [
            MagicMock(text="not json garbage"),
            MagicMock(text='{"tool": "port_scan", "category": "scanner", "options": {}}'),
            MagicMock(text='{"done": true, "summary": "finished"}'),
        ]
        router.get_provider.return_value = provider

        agent, engine, memory = _make_agent(router)
        engine.execute_task = MagicMock(
            side_effect=lambda task: _coro(TaskResult(task_id="t1", status="success", findings=[]))
        )

        objective = MagicMock(id="obj-1", description="desc", done_when="done")
        report = asyncio.run(
            agent.run_objective(objective, MagicMock(), "eng-1", "localhost", "domain", "goal")
        )

        self.assertEqual(report.status, "completed")
        self.assertEqual(report.summary, "finished")
        self.assertEqual(provider.complete.call_count, 3)

    def test_gives_up_after_max_consecutive_failures(self):
        from redops.core.cyber_agent import _MAX_CONSECUTIVE_FAILURES

        router = MagicMock()
        router.route.return_value = _cloud_decision()
        provider = MagicMock()
        provider.complete.return_value = MagicMock(text="still garbage")
        router.get_provider.return_value = provider

        agent, engine, memory = _make_agent(router)
        engine.execute_task = MagicMock()

        objective = MagicMock(id="obj-1", description="desc", done_when="done")
        report = asyncio.run(
            agent.run_objective(objective, MagicMock(), "eng-1", "localhost", "domain", "goal")
        )

        # Never ran a tool, LLM never produced a usable choice -> failed, not completed.
        self.assertEqual(report.status, "failed")
        self.assertEqual(provider.complete.call_count, _MAX_CONSECUTIVE_FAILURES)
        engine.execute_task.assert_not_called()

    def test_failure_summary_names_why_the_llm_gave_nothing(self):
        """The failure reason shown to the operator is the cause (here a missing API key),
        not 'No successful tool runs (0 attempted: none)'."""
        router = MagicMock()
        router.route.return_value = _cloud_decision()
        provider = MagicMock()
        provider.complete.side_effect = RuntimeError("OpenRouter API key not configured")
        router.get_provider.return_value = provider
        agent, engine, memory = _make_agent(router)
        agent._make_provider = lambda d: provider

        objective = MagicMock(id="obj-1", description="desc", done_when="done")
        report = asyncio.run(
            agent.run_objective(objective, MagicMock(), "eng-1", "localhost", "domain", "goal")
        )
        self.assertEqual(report.status, "failed")
        self.assertIn("OpenRouter API key not configured", report.summary)
        self.assertNotIn("No successful tool runs", report.summary)

    def test_failure_summary_names_unknown_tool_replies(self):
        """The model answers fine but names tools that do not exist: the objective fails
        with 'unknown tool', not an unexplained 'no successful tool runs (0 attempted)'."""
        router = MagicMock()
        router.route.return_value = _cloud_decision()
        provider = MagicMock()
        provider.complete.return_value = MagicMock(text='{"tool": "exploration", "options": {}}')
        router.get_provider.return_value = provider
        agent, engine, memory = _make_agent(router)
        agent._make_provider = lambda d: provider

        objective = MagicMock(id="obj-2", description="desc", done_when="done")
        report = asyncio.run(
            agent.run_objective(objective, MagicMock(), "eng-1", "localhost", "domain", "goal")
        )
        self.assertEqual(report.status, "failed")
        self.assertIn("unknown tool 'exploration'", report.summary)
        self.assertNotIn("No successful tool runs", report.summary)
        from redops.core.cyber_agent import _MAX_CONSECUTIVE_FAILURES
        self.assertEqual(provider.complete.call_count, _MAX_CONSECUTIVE_FAILURES)

    def _run(self, agent):
        objective = MagicMock(id="obj-2", description="desc", done_when="done")
        return asyncio.run(
            agent.run_objective(objective, MagicMock(), "eng-1", "localhost", "domain", "goal")
        )

    def test_summary_includes_offending_tool_and_allowed_list(self):
        router = MagicMock()
        router.route.return_value = _cloud_decision()
        provider = MagicMock()
        provider.complete.return_value = MagicMock(text='{"tool": "burp_suite", "options": {}}')
        agent, engine, memory = _make_agent(router)
        agent._make_provider = lambda d: provider
        report = self._run(agent)
        self.assertIn("unknown tool 'burp_suite'", report.summary)
        self.assertIn("allowed: port_scan", report.summary)

    def test_summary_includes_unparseable_reply_text(self):
        router = MagicMock()
        router.route.return_value = _cloud_decision()
        provider = MagicMock()
        provider.complete.return_value = MagicMock(text='{"tool_name": "port_scan"}')
        agent, engine, memory = _make_agent(router)
        agent._make_provider = lambda d: provider
        report = self._run(agent)
        self.assertIn('missing "tool"', report.summary)
        self.assertIn('{"tool_name": "port_scan"}', report.summary)

    def test_no_available_tool_fails_without_asking_the_model(self):
        router = MagicMock()
        router.route.return_value = _cloud_decision()
        provider = MagicMock()
        agent, engine, memory = _make_agent(router)
        agent._make_provider = lambda d: provider
        agent._planner.permits.return_value = "excluded by the runbook"
        report = self._run(agent)
        self.assertEqual(report.status, "failed")
        self.assertIn("No tool is available", report.summary)
        self.assertIn("port_scan: excluded by the runbook", report.summary)
        provider.complete.assert_not_called()

    def test_reply_with_reasoning_before_json_and_urls_is_accepted(self):
        """A real gpt-4o-mini reply: reasoning prose, then JSON with ports and a urls list."""
        from redops.core.task_contract import validate_llm_options
        urls = [f"http://localhost:9000/{p}" for p in (".ssh", ".profile", "go", "index.html")]
        text = ("The objective: enumerate ports.\nLet me construct valid JSON carefully.\n\nJSON:\n"
                + json.dumps({"tool": "web_param_discovery", "category": "browser",
                              "options": {"ports": [9000], "urls": urls}}, indent=2))
        agent, _, _ = _make_agent(MagicMock())
        choice, error = agent._parse_choice_checked(text)
        self.assertEqual(error, "")
        self.assertEqual(agent._tool_to_capability(choice["tool"]), "web_param_discovery")
        self.assertEqual(validate_llm_options("web_param_discovery", choice["options"])["urls"], urls)

    def test_reply_token_cap_fits_a_long_url_list(self):
        from redops.core.cyber_agent import _MAX_REPLY_TOKENS
        self.assertGreaterEqual(_MAX_REPLY_TOKENS, 1000)

    def _done_agent(self, completed):
        router = MagicMock()
        router.route.return_value = _cloud_decision()
        provider = MagicMock()
        provider.complete.return_value = MagicMock(text='{"done": true, "summary": "nothing more to do"}')
        agent, engine, memory = _make_agent(router)
        agent._make_provider = lambda d: provider
        memory.get_completed_capabilities.return_value = set(completed)
        return agent, provider

    def _run_caps(self, agent, caps):
        objective = MagicMock(id="obj-3", description="d", done_when="x", capabilities=caps)
        return asyncio.run(agent.run_objective(objective, MagicMock(), "e", "localhost", "domain", "g"))

    def test_done_is_completion_when_earlier_runs_covered_the_objective(self):
        agent, provider = self._done_agent({"web_param_discovery", "web_vuln_scan"})
        report = self._run_caps(agent, ["web_param_discovery", "web_vuln_scan"])
        self.assertEqual(report.status, "completed")
        self.assertIn("already covered by earlier runs", report.summary)

    def test_done_is_a_failure_naming_what_was_never_run(self):
        agent, provider = self._done_agent({"web_param_discovery"})
        report = self._run_caps(agent, ["web_param_discovery", "vuln_scan"])
        self.assertEqual(report.status, "failed")
        self.assertIn("without any tool running successfully", report.summary)
        self.assertIn("not run: vuln_scan", report.summary)

    def test_done_with_nothing_ever_run_is_a_failure(self):
        agent, provider = self._done_agent(set())
        report = self._run_caps(agent, ["vuln_scan"])
        self.assertEqual(report.status, "failed")

    def test_single_hiccup_does_not_end_objective_early(self):
        """The old code: ANY None choice -> immediate break, objective marked
        done/failed based on whatever ran so far. Now one bad call among good
        ones should not truncate the tool-calling loop."""
        router = MagicMock()
        router.route.return_value = _cloud_decision()
        provider = MagicMock()
        provider.complete.side_effect = [
            MagicMock(text='{"tool": "port_scan", "category": "scanner", "options": {}}'),
            MagicMock(text="transient garbage"),  # hiccup mid-loop
            MagicMock(text='{"tool": "cve_correlation", "category": "knowledge", "options": {}}'),
            MagicMock(text='{"done": true, "summary": "done"}'),
        ]
        router.get_provider.return_value = provider

        agent, engine, memory = _make_agent(router)
        engine.execute_task = MagicMock(
            side_effect=lambda task: _coro(TaskResult(task_id="t1", status="success", findings=[]))
        )

        objective = MagicMock(id="obj-1", description="desc", done_when="done")
        report = asyncio.run(
            agent.run_objective(objective, MagicMock(), "eng-1", "localhost", "domain", "goal")
        )

        self.assertEqual(report.status, "completed")
        self.assertEqual(len(report.tool_calls), 2)  # both real tools ran despite the hiccup

    def test_hallucinated_tool_name_does_not_crash_the_objective(self):
        """Regression: an LLM-invented tool name like "exploration" (not in
        CAPABILITY_REGISTRY) used to flow straight into get_capability() and
        raise an uncaught KeyError, crashing the whole engagement. It should
        instead be treated as an unusable choice and retried."""
        router = MagicMock()
        router.route.return_value = _cloud_decision()
        provider = MagicMock()
        provider.complete.side_effect = [
            MagicMock(text='{"tool": "exploration", "category": "scanner", "options": {}}'),
            MagicMock(text='{"tool": "port_scan", "category": "scanner", "options": {}}'),
            MagicMock(text='{"done": true, "summary": "done"}'),
        ]
        router.get_provider.return_value = provider

        agent, engine, memory = _make_agent(router)
        engine.execute_task = MagicMock(
            side_effect=lambda task: _coro(TaskResult(task_id="t1", status="success", findings=[]))
        )

        objective = MagicMock(id="obj-1", description="desc", done_when="done")
        report = asyncio.run(
            agent.run_objective(objective, MagicMock(), "eng-1", "localhost", "domain", "goal")
        )  # must not raise KeyError

        self.assertEqual(report.status, "completed")
        self.assertEqual(len(report.tool_calls), 1)


async def _coro_impl(value):
    return value


def _coro(value):
    return _coro_impl(value)
if __name__ == "__main__":
    unittest.main()


class ToolNameResolutionTests(unittest.TestCase):
    """LLM tool names: canonical capability ids and binary/adapter ids resolve; nonsense is rejected."""

    def setUp(self):
        self.agent, _, _ = _make_agent(MagicMock())

    def test_canonical_capability_ids_resolve(self):
        for cap in ("port_scan", "web_path_discovery", "web_param_discovery",
                    "web_vuln_scan", "cve_correlation", "exploitation"):
            self.assertEqual(self.agent._tool_to_capability(cap), cap)

    def test_sqlmap_resolves_to_exploitation(self):
        self.assertEqual(self.agent._tool_to_capability("sqlmap"), "exploitation")

    def test_other_binary_ids_resolve(self):
        self.assertEqual(self.agent._tool_to_capability("nmap"), "port_scan")
        self.assertEqual(self.agent._tool_to_capability("ffuf"), "web_path_discovery")
        self.assertEqual(self.agent._tool_to_capability("owasp_checker"), "web_vuln_scan")

    def test_resolution_is_case_and_whitespace_insensitive(self):
        self.assertEqual(self.agent._tool_to_capability("  SQLMAP "), "exploitation")

    def test_nonsense_names_rejected(self):
        for bad in ("exploration", "metasploit", "", "rm -rf /", None, 42):
            self.assertEqual(self.agent._tool_to_capability(bad), "", bad)

    def test_every_alias_targets_a_registered_capability(self):
        from redops.core.cyber_agent import _TOOL_ALIASES
        from redops.core.capability_registry import CAPABILITY_REGISTRY
        for alias, cap in _TOOL_ALIASES.items():
            self.assertIn(cap, CAPABILITY_REGISTRY, alias)

    def test_prompt_lists_only_valid_names(self):
        from redops.core.cyber_agent import _TOOL_LIST
        from redops.core.capability_registry import CAPABILITY_REGISTRY
        captured = {}

        def _complete(prompt, *a, **k):
            captured["p"] = prompt
            return MagicMock(text="{}")

        self.agent._router.route.return_value = _cloud_decision()
        self.agent._make_provider = lambda d: MagicMock(complete=_complete)
        self.agent._llm_pick_tool("goal", "obj", "done", "ctx")

        names = [t["tool"] for t in _TOOL_LIST]
        for n in names:
            self.assertIn(n, CAPABILITY_REGISTRY)
        self.assertIn("EXACTLY one of: " + ", ".join(names), captured["p"])
        self.assertNotIn("exploration", captured["p"])
