"""Tests for the Laya decision engine and its Ollama-backed provider."""
from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch

import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.core.decision_engine import DecisionEngine
from redops.llm.base import CompletionResult


def _cloud_result(text: str) -> CompletionResult:
    return CompletionResult(
        text=text, prompt_tokens=10, completion_tokens=10,
        model="gpt-oss:20b-cloud", provider="ollama", latency_ms=1,
    )


class TestDecisionEngineEvaluate(unittest.TestCase):
    def test_evaluate_uses_cloud_text_not_completion_result(self):
        """Regression: cloud.complete() returns a CompletionResult, not a str."""
        cloud = MagicMock()
        cloud.complete.return_value = _cloud_result(
            '{"nmap": "Is the attack surface unknown?"}'
        )
        decision = MagicMock()
        decision.decide.return_value = {"probabilities": {"Yes": 0.9, "No": 0.1}}

        engine = DecisionEngine(cloud, decision)
        scores = engine.evaluate("ctx", "objective", ["nmap"])

        self.assertEqual(scores, {"nmap": 0.9})
        decision.decide.assert_called_once()

    def test_evaluate_falls_back_to_equal_scores_on_cloud_failure(self):
        cloud = MagicMock()
        cloud.complete.side_effect = RuntimeError("cloud unreachable")
        decision = MagicMock()

        engine = DecisionEngine(cloud, decision)
        scores = engine.evaluate("ctx", "objective", ["nmap", "ffuf"])

        self.assertEqual(scores, {"nmap": 0.5, "ffuf": 0.5})
        decision.decide.assert_not_called()

    def test_evaluate_passes_configured_cloud_model_not_hardcoded(self):
        cloud = MagicMock()
        cloud.complete.return_value = _cloud_result('{"nmap": "q?"}')
        decision = MagicMock()
        decision.decide.return_value = {"probabilities": {"Yes": 1.0}}

        engine = DecisionEngine(cloud, decision, cloud_model="my-custom-model")
        engine.evaluate("ctx", "objective", ["nmap"])

        called_model = cloud.complete.call_args[0][1]
        self.assertEqual(called_model, "my-custom-model")


class TestDecisionEngineVerifyCondition(unittest.TestCase):
    def test_verify_condition_uses_cloud_text_not_completion_result(self):
        cloud = MagicMock()
        cloud.complete.return_value = _cloud_result("Is a vulnerability present?")
        decision = MagicMock()
        decision.decide.return_value = {"probabilities": {"Yes": 0.95, "No": 0.05}}

        engine = DecisionEngine(cloud, decision)
        prob = engine.verify_condition("finding data", "vulnerability found")

        self.assertEqual(prob, 0.95)

    def test_verify_condition_returns_unknown_on_failure(self):
        cloud = MagicMock()
        cloud.complete.side_effect = RuntimeError("boom")
        decision = MagicMock()

        engine = DecisionEngine(cloud, decision)
        prob = engine.verify_condition("finding data", "condition")

        # Unknown, not a confident "no": the caller falls back to its deterministic check.
        self.assertIsNone(prob)


class TestOllayaProvider(unittest.TestCase):
    def test_decide_parses_markdown_fenced_json(self):
        from redops.llm.ollaya_provider import OllayaProvider

        provider = OllayaProvider("http://localhost:11434")
        fake_response = MagicMock()
        fake_response.json.return_value = {"response": '```json\n{"Yes": 1.0, "No": 0.0}\n```'}
        fake_response.raise_for_status.return_value = None

        with patch("redops.llm.ollaya_provider.requests.post", return_value=fake_response) as post:
            result = provider.decide("context", "question?", ["Yes", "No"], model="m")

        self.assertEqual(result, {"probabilities": {"Yes": 1.0, "No": 0.0}})
        self.assertEqual(post.call_args.kwargs["json"]["format"], "json")

    def test_decide_normalizes_probabilities_that_dont_sum_to_one(self):
        from redops.llm.ollaya_provider import OllayaProvider

        provider = OllayaProvider("http://localhost:11434")
        fake_response = MagicMock()
        fake_response.json.return_value = {"response": '{"Yes": 0.6, "No": 0.6}'}
        fake_response.raise_for_status.return_value = None

        with patch("redops.llm.ollaya_provider.requests.post", return_value=fake_response):
            result = provider.decide("context", "question?", ["Yes", "No"], model="m")

        self.assertAlmostEqual(result["probabilities"]["Yes"], 0.5)
        self.assertAlmostEqual(result["probabilities"]["No"], 0.5)

    def test_decide_returns_error_on_unparseable_response(self):
        from redops.llm.ollaya_provider import OllayaProvider

        provider = OllayaProvider("http://localhost:11434")
        fake_response = MagicMock()
        fake_response.json.return_value = {"response": "not json at all"}
        fake_response.raise_for_status.return_value = None

        with patch("redops.llm.ollaya_provider.requests.post", return_value=fake_response):
            result = provider.decide("context", "question?", ["Yes", "No"], model="m")

        self.assertIn("error", result)

    def test_decide_returns_error_on_connection_failure(self):
        from redops.llm.ollaya_provider import OllayaProvider
        import requests as requests_module

        provider = OllayaProvider("http://localhost:11434")
        with patch(
            "redops.llm.ollaya_provider.requests.post",
            side_effect=requests_module.ConnectionError("refused"),
        ):
            result = provider.decide("context", "question?", ["Yes", "No"], model="m")

        self.assertIn("error", result)

    def test_sends_bearer_token_when_api_key_set(self):
        from redops.llm.ollaya_provider import OllayaProvider

        provider = OllayaProvider("https://ollama.com", api_key="secret-key")
        fake_response = MagicMock()
        fake_response.json.return_value = {"response": '{"Yes": 1.0}'}
        fake_response.raise_for_status.return_value = None

        with patch("redops.llm.ollaya_provider.requests.post", return_value=fake_response) as post:
            provider.decide("ctx", "q?", ["Yes"], model="m")

        self.assertEqual(post.call_args.kwargs["headers"]["Authorization"], "Bearer secret-key")


if __name__ == "__main__":
    unittest.main()
