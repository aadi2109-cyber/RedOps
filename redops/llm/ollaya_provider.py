from __future__ import annotations

import requests
import logging
from redops.llm.base import LLMProvider, CompletionOptions

logger = logging.getLogger(__name__)

class OllayaProvider(LLMProvider):
    """
    Provider for Ollaya decision models (e.g., Laya).
    Laya models are non-autoregressive and return calibrated probabilities for typed questions.
    """
    def __init__(self, base_url: str = "http://localhost:11434") -> None:
        self.base_url = base_url.rstrip("/")

    def complete(self, prompt: str, model: str, options: CompletionOptions) -> str:
        """
        Laya doesn't 'complete' text. It answers typed questions.
        This method is a shim for compatibility; use 'decide' instead.
        """
        return "Laya is a decision model. Use the decide() method."

    def is_available(self) -> bool:
        """Check if Ollaya server is reachable."""
        try:
            response = requests.get(f"{self.base_url}/api/tags", timeout=2)
            return response.status_code == 200
        except Exception:
            return False

    def estimate_cost(self, prompt_tokens: int, completion_tokens: int, model: str) -> float:
        """Laya is local; cost is zero."""
        return 0.0

    def decide(self, text: str, question: str, options: list[str], model: str = "laya") -> dict:
        """
        Ask a typed question to a Laya model.
        Returns a mapping of option -> probability.
        """
        endpoint = f"{self.base_url}/decide"
        payload = {
            "model": model,
            "text": text,
            "question": question,
            "options": options,
        }
        try:
            response = requests.post(endpoint, json=payload, timeout=10)
            response.raise_for_status()
            return response.json()  # Expected: {"probabilities": {"Yes": 0.9, "No": 0.1}}
        except Exception as e:
            logger.error("Ollaya decision failed: %s", e)
            return {"error": str(e)}
