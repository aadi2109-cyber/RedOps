"""OpenRouter 429s: waited out per the server's Retry-After, and named when they persist."""
import asyncio
import io
import json
import unittest
import urllib.error
from email.message import Message
from unittest.mock import MagicMock, patch

from redops.llm.base import CompletionOptions, LLMTransportError
from redops.llm.openrouter_provider import OpenRouterProvider


def _http_429(body="rate limit exceeded", retry_after=None):
    headers = Message()
    if retry_after is not None:
        headers["Retry-After"] = str(retry_after)
    return urllib.error.HTTPError("http://x", 429, "Too Many Requests", headers, io.BytesIO(body.encode()))


class _Resp:
    def __init__(self, payload):
        self._b = json.dumps(payload).encode()

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


_OK = {"choices": [{"message": {"content": '{"done": true}'}}], "usage": {}}


def _provider(sleeps, **kw):
    return OpenRouterProvider(api_key="k", sleep=sleeps.append, **kw)


def _call(provider):
    return provider.complete("p", "openai/gpt-4o-mini", CompletionOptions())


class TestOpenRouterRateLimit(unittest.TestCase):
    def test_waits_for_retry_after_then_succeeds(self):
        sleeps = []
        with patch("urllib.request.urlopen", side_effect=[_http_429(retry_after=7), _Resp(_OK)]) as u:
            result = _call(_provider(sleeps))
        self.assertEqual(result.text, '{"done": true}')
        self.assertEqual(sleeps, [7.0])
        self.assertEqual(u.call_count, 2)

    def test_backs_off_when_no_retry_after_and_gives_up_after_max_attempts(self):
        sleeps = []
        with patch("urllib.request.urlopen", side_effect=[_http_429()] * 3):
            with self.assertRaises(LLMTransportError) as ctx:
                _call(_provider(sleeps))
        self.assertEqual(sleeps, [3.0, 6.0])
        self.assertEqual(ctx.exception.kind, "rate_limit")
        self.assertIn("too many requests per minute", str(ctx.exception))

    def test_daily_quota_is_not_retried(self):
        sleeps = []
        body = "Rate limit exceeded: free-models-per-day"
        with patch("urllib.request.urlopen", side_effect=[_http_429(body)] * 3) as u:
            with self.assertRaises(LLMTransportError) as ctx:
                _call(_provider(sleeps))
        self.assertEqual(ctx.exception.kind, "quota")
        self.assertEqual(sleeps, [])
        self.assertEqual(u.call_count, 1)

    def test_a_very_long_retry_after_is_reported_not_slept(self):
        sleeps = []
        with patch("urllib.request.urlopen", side_effect=[_http_429(retry_after=600)]):
            with self.assertRaises(LLMTransportError) as ctx:
                _call(_provider(sleeps))
        self.assertEqual(sleeps, [])
        self.assertEqual(ctx.exception.retry_after, 600.0)
        self.assertIn("retry after 600s", str(ctx.exception))


class TestAgentNamesRateLimit(unittest.TestCase):
    def _agent(self, error):
        from redops.core.cyber_agent import CyberAgent
        router = MagicMock()
        decision = MagicMock(route="CLOUD", model="m", provider="openrouter")
        router.route.return_value = decision
        provider = MagicMock()
        provider.complete.side_effect = error
        memory = MagicMock()
        memory.get_planning_context.return_value = MagicMock(text="no facts yet")
        agent = CyberAgent(router, MagicMock(), MagicMock(), memory, MagicMock(), MagicMock())
        agent._make_provider = lambda d: provider
        return agent, provider

    def _run(self, agent):
        objective = MagicMock(id="obj-2", description="d", done_when="x")
        return asyncio.run(agent.run_objective(objective, MagicMock(), "e", "localhost", "domain", "g"))

    def test_rate_limit_stops_the_objective_with_the_reason_and_no_hammering(self):
        err = LLMTransportError("rate_limit", "OpenRouter rate limit: too many requests per minute (HTTP 429)", 42)
        agent, provider = self._agent(err)
        report = self._run(agent)
        self.assertEqual(report.status, "failed")
        self.assertIn("provider throttled", report.summary)
        self.assertIn("too many requests per minute", report.summary)
        self.assertEqual(provider.complete.call_count, 1)

    def test_daily_quota_is_named(self):
        err = LLMTransportError("quota", "OpenRouter daily request quota is used up (HTTP 429)")
        agent, _ = self._agent(err)
        self.assertIn("daily request quota", self._run(agent).summary)


if __name__ == "__main__":
    unittest.main()
