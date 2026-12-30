"""Transport classification, retry, and local fallback for LLM calls.

No test touches the network: urlopen and provider objects are mocked.
"""
from __future__ import annotations

import io
import json
import socket
import sys
import pathlib
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.core.cyber_agent import CyberAgent
from redops.core.llm_router import RoutingDecision
from redops.llm.base import CompletionOptions, LLMTransportError
from redops.llm.ollama_provider import OllamaProvider


def _ok_response(text: str = "{}"):
    body = json.dumps({"response": text, "prompt_eval_count": 1, "eval_count": 1}).encode()
    resp = MagicMock()
    resp.read.return_value = body
    cm = MagicMock()
    cm.__enter__.return_value = resp
    cm.__exit__.return_value = False
    return cm


def _provider(max_attempts=3):
    sleeps: list[float] = []
    provider = OllamaProvider(
        base_url="https://ollama.com", api_key="k",
        max_attempts=max_attempts, backoff_seconds=1.0, sleep=sleeps.append,
    )
    return provider, sleeps


OPTS = CompletionOptions()


class TestOllamaTransportClassification(unittest.TestCase):

    def _call(self, side_effect, max_attempts=1):
        provider, sleeps = _provider(max_attempts)
        with patch("redops.llm.ollama_provider.urlopen", side_effect=side_effect) as up:
            with self.assertRaises(LLMTransportError) as ctx:
                provider.complete("hi", "m", OPTS)
        return ctx.exception, up, sleeps

    def test_dns_failure_is_classified_and_retryable(self):
        exc, _, _ = self._call(URLError(socket.gaierror(-3, "Temporary failure in name resolution")))
        self.assertEqual(exc.kind, "dns")
        self.assertTrue(exc.retryable)
        self.assertIn("Ollama request failed", str(exc))
        self.assertIn("Temporary failure in name resolution", str(exc))

    def test_connection_refused_is_connect_and_retryable(self):
        exc, _, _ = self._call(URLError(ConnectionRefusedError(111, "refused")))
        self.assertEqual(exc.kind, "connect")
        self.assertTrue(exc.retryable)

    def test_timeout_is_classified_and_retryable(self):
        exc, _, _ = self._call(socket.timeout("timed out"))
        self.assertEqual(exc.kind, "timeout")
        self.assertTrue(exc.retryable)

    def test_http_error_is_not_retryable(self):
        http = HTTPError("https://ollama.com/api/generate", 401, "Unauthorized", {}, io.BytesIO(b""))
        exc, up, sleeps = self._call(http, max_attempts=3)
        self.assertEqual(exc.kind, "http")
        self.assertFalse(exc.retryable)
        self.assertEqual(up.call_count, 1)
        self.assertEqual(sleeps, [])


class TestOllamaRetry(unittest.TestCase):

    def test_retries_dns_failures_with_exponential_backoff_then_raises(self):
        provider, sleeps = _provider(max_attempts=3)
        err = URLError(socket.gaierror(-3, "Temporary failure in name resolution"))
        with patch("redops.llm.ollama_provider.urlopen", side_effect=err) as up:
            with self.assertRaises(LLMTransportError) as ctx:
                provider.complete("hi", "m", OPTS)
        self.assertEqual(ctx.exception.kind, "dns")
        self.assertEqual(up.call_count, 3)
        self.assertEqual(sleeps, [1.0, 2.0])

    def test_succeeds_when_transient_failure_clears(self):
        provider, sleeps = _provider(max_attempts=3)
        err = URLError(socket.gaierror(-3, "Temporary failure in name resolution"))
        with patch("redops.llm.ollama_provider.urlopen", side_effect=[err, _ok_response("hello")]) as up:
            result = provider.complete("hi", "m", OPTS)
        self.assertEqual(result.text, "hello")
        self.assertEqual(up.call_count, 2)
        self.assertEqual(sleeps, [1.0])

    def test_default_base_url_is_localhost_not_docker_host(self):
        self.assertEqual(OllamaProvider()._base_url, "http://localhost:11434")


class TestCyberAgentLocalFallback(unittest.TestCase):

    def _agent(self, cloud_provider, local_provider, policy="warn_and_fallback"):
        router = MagicMock()
        cloud = RoutingDecision(
            route="CLOUD", provider="ollama", model="gpt-oss:20b-cloud", reason="t",
            estimated_cost_usd=0.0, fallback_strategy="USE_LOCAL", cache_eligible=False,
        )
        router.route.return_value = cloud
        router.get_provider.side_effect = lambda route: cloud_provider if route == "CLOUD" else local_provider
        settings = SimpleNamespace(
            llm_cloud_fallback_policy=policy, local_reasoning_model="dolphin-mistral",
        )
        return CyberAgent(router, MagicMock(), MagicMock(), MagicMock(), MagicMock(), settings)

    def _pick(self, agent):
        return agent._llm_pick_tool("goal", "obj", "done", "ctx")[0]

    def test_falls_back_to_local_model_with_warning_when_cloud_unreachable(self):
        cloud = MagicMock()
        cloud.complete.side_effect = LLMTransportError("dns", "Ollama request failed: name resolution")
        local = MagicMock()
        local.complete.return_value = MagicMock(text='{"tool": "port_scan", "options": {}}')
        agent = self._agent(cloud, local)

        with self.assertLogs("redops.core.cyber_agent", level="WARNING") as logs:
            choice = self._pick(agent)

        self.assertEqual(choice, {"tool": "port_scan", "options": {}})
        local_model = local.complete.call_args.args[1]
        self.assertEqual(local_model, "dolphin-mistral")
        self.assertTrue(any("falling back to local model" in line for line in logs.output))
        self.assertTrue(any("(dns" in line for line in logs.output))

    def test_no_fallback_when_policy_is_not_warn_and_fallback(self):
        cloud = MagicMock()
        cloud.complete.side_effect = LLMTransportError("dns", "name resolution")
        local = MagicMock()
        agent = self._agent(cloud, local, policy="fail")

        with self.assertLogs("redops.core.cyber_agent", level="WARNING") as logs:
            choice = self._pick(agent)

        self.assertIsNone(choice)
        local.complete.assert_not_called()
        self.assertTrue(any("unreachable (dns)" in line for line in logs.output))

    def test_non_transport_cloud_error_does_not_fall_back(self):
        cloud = MagicMock()
        cloud.complete.side_effect = RuntimeError("bad request")
        local = MagicMock()
        agent = self._agent(cloud, local)

        with self.assertLogs("redops.core.cyber_agent", level="WARNING"):
            self.assertIsNone(self._pick(agent))
        local.complete.assert_not_called()


if __name__ == "__main__":
    unittest.main()


class TestOllamaContextLength(unittest.TestCase):
    """The local server is asked for the context length the prompt was sized for."""

    @staticmethod
    def _body(provider):
        resp = MagicMock()
        resp.read.return_value = json.dumps({"response": "ok"}).encode()
        cm = MagicMock()
        cm.__enter__.return_value = resp
        cm.__exit__.return_value = False
        with patch("redops.llm.ollama_provider.urlopen", return_value=cm) as up:
            provider.complete("hi", "m", OPTS)
        return json.loads(up.call_args.args[0].data)

    def test_num_ctx_is_sent_when_configured(self):
        self.assertEqual(self._body(OllamaProvider(num_ctx=32768))["options"], {"num_ctx": 32768})

    def test_nothing_is_added_when_not_configured_or_not_a_number(self):
        for value in (None, 0, -1, "big", True):
            self.assertNotIn("options", self._body(OllamaProvider(num_ctx=value)))

    def test_router_sizes_the_local_server_but_not_ollama_cloud(self):
        from redops.core.llm_router import LLMRouter
        settings = SimpleNamespace(local_context_tokens=32768, cloud_provider="ollama", ollama_api_key="k")
        router = LLMRouter.__new__(LLMRouter)
        router.settings = settings
        local, _ = router._build_provider("LOCAL")
        cloud, _ = router._build_provider("CLOUD")
        self.assertEqual(local._num_ctx, 32768)
        self.assertIsNone(cloud._num_ctx)
