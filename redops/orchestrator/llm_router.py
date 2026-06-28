# DEPRECATED: v0.1 — superseded by redops/core/llm_router.py
# Do not import. Retained for reference only.

from __future__ import annotations

import json
from dataclasses import dataclass
from urllib.error import URLError
from urllib.request import Request, urlopen

try:
    from redops.config import Settings
    from redops.orchestrator.operator_log import OperatorLog
except ImportError:
    from config import Settings
    from orchestrator.operator_log import OperatorLog


@dataclass(slots=True)
class RoutingDecision:
    task_type: str
    route: str
    model: str
    reason: str


class LLMRouter:
    def __init__(self, settings: Settings, operator_log: OperatorLog) -> None:
        self.settings = settings
        self.operator_log = operator_log

    def complete(self, task_type: str, prompt: str) -> str:
        decision = self.decide(task_type)
        self._log_decision(decision)
        if decision.route == "cloud":
            try:
                return self._complete_cloud(decision.model, prompt)
            except Exception as exc:
                if self.settings.llm_cloud_fallback_policy != "warn_and_fallback":
                    raise
                fallback = RoutingDecision(
                    task_type=task_type,
                    route="local",
                    model=self.settings.local_reasoning_model,
                    reason=f"cloud unavailable; warning operator and falling back locally: {exc.__class__.__name__}",
                )
                self._log_decision(fallback)
                return self._complete_local(fallback.model, prompt)
        return self._complete_local(decision.model, prompt)

    def decide(self, task_type: str) -> RoutingDecision:
        if task_type in {"generate_code", "review_code", "build_script"}:
            return RoutingDecision(task_type, "local", self.settings.local_code_model, "code task routed to local code model")
        if task_type in {"summarize_recon", "classify_finding"}:
            return RoutingDecision(task_type, "local", self.settings.local_reasoning_model, "routine reasoning task routed locally")
        return RoutingDecision(task_type, "cloud", self.settings.cloud_model, "complex orchestration reasoning routed to cloud")

    def _complete_local(self, model: str, prompt: str) -> str:
        body = json.dumps({"model": model, "prompt": prompt, "stream": False}).encode("utf-8")
        request = Request(
            f"{self.settings.ollama_base_url.rstrip('/')}/api/generate",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, timeout=60) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except URLError as exc:
            raise RuntimeError(f"Ollama request failed: {exc}") from exc
        return str(payload.get("response", ""))

    def _complete_cloud(self, model: str, prompt: str) -> str:
        if not self.settings.anthropic_api_key:
            raise RuntimeError("Anthropic API key is not configured.")
        from anthropic import Anthropic

        client = Anthropic(api_key=self.settings.anthropic_api_key)
        message = client.messages.create(
            model=model,
            max_tokens=2048,
            messages=[{"role": "user", "content": prompt}],
        )
        return "".join(block.text for block in message.content if getattr(block, "type", None) == "text")

    def _log_decision(self, decision: RoutingDecision) -> None:
        self.operator_log.emit(
            "llm.routing_decision",
            task_type=decision.task_type,
            route=decision.route,
            model=decision.model,
            reason=decision.reason,
        )
