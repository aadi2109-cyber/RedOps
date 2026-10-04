from __future__ import annotations

import json
import logging

import requests

from redops.llm.base import LLMProvider, CompletionOptions

logger = logging.getLogger(__name__)


class OllayaProvider(LLMProvider):
    """
    "Laya" decision-model shim: asks a real Ollama model (local by default) a
    typed yes/no question and extracts a calibrated probability, instead of a
    free-form completion. There is no separate decision-model server — this
    uses Ollama's standard /api/generate with format="json" to force a
    structured, parseable answer out of whatever chat model is configured.
    """

    def __init__(self, base_url: str = "http://localhost:11434", api_key: str | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        return headers

    def complete(self, prompt: str, model: str, options: CompletionOptions) -> str:
        """
        Laya doesn't 'complete' text. It answers typed questions.
        This method is a shim for compatibility; use 'decide' instead.
        """
        return "Laya is a decision model. Use the decide() method."

    def is_available(self) -> bool:
        """Check if the underlying Ollama server is reachable."""
        try:
            response = requests.get(f"{self.base_url}/api/tags", headers=self._headers(), timeout=2)
            return response.status_code == 200
        except Exception:
            return False

    def estimate_cost(self, prompt_tokens: int, completion_tokens: int, model: str) -> float:
        """Laya runs on the local/cloud Ollama model; no separate cost accounting."""
        return 0.0

    def decide(self, text: str, question: str, options: list[str], model: str = "llama3.1:latest") -> dict:
        """
        Ask a typed yes/no-style question, backed by a real Ollama chat model
        constrained to JSON output. Returns {"probabilities": {option: float}}
        normalized to sum to 1.0, or {"error": ...} if the call/parse failed.
        """
        prompt = (
            "You are a calibrated decision model. Given the context and question below, "
            "estimate the probability of each possible answer being correct.\n\n"
            f"Context:\n{text}\n\n"
            f"Question: {question}\n"
            f"Possible answers: {options}\n\n"
            "Respond with ONLY a JSON object mapping each possible answer (exactly as "
            "given) to a probability between 0 and 1, summing to 1.0. "
            f'Example: {{"{options[0] if options else "Yes"}": 0.8}}'
        )
        payload = {
            "model": model,
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.0},
        }
        try:
            response = requests.post(
                f"{self.base_url}/api/generate", json=payload, headers=self._headers(), timeout=30,
            )
            response.raise_for_status()
            raw = response.json().get("response", "")
            start = raw.find("{")
            end = raw.rfind("}") + 1
            parsed = json.loads(raw[start:end]) if start != -1 and end > start else {}
        except Exception as e:
            logger.error("Ollaya decision failed: %s", e)
            return {"error": str(e)}

        probs = {}
        for opt in options:
            try:
                probs[opt] = max(0.0, float(parsed.get(opt, 0.0)))
            except (TypeError, ValueError):
                probs[opt] = 0.0

        total = sum(probs.values())
        if total <= 0:
            logger.warning("Ollaya decision returned no usable probabilities: %r", parsed)
            return {"error": "no usable probabilities in model response", "raw": parsed}

        probs = {k: v / total for k, v in probs.items()}
        return {"probabilities": probs}
