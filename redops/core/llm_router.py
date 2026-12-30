from __future__ import annotations

from dataclasses import dataclass

from redops.core.events import Event, LLM_ROUTED
import logging

logger = logging.getLogger(__name__)


@dataclass
class RoutingRequest:
    task_type: str
    prompt_token_estimate: int
    data_sensitivity: str  # PUBLIC | INTERNAL | CONFIDENTIAL | SECRET
    latency_requirement: str  # REALTIME | FAST | ASYNC
    complexity: str  # LOW | MEDIUM | HIGH
    privacy_required: bool
    caller: str


@dataclass
class RoutingDecision:
    route: str  # LOCAL | CLOUD
    provider: str  # "ollama" | "anthropic"
    model: str
    reason: str
    estimated_cost_usd: float
    fallback_strategy: str  # FAIL | USE_LOCAL | DEGRADE | PROMPT_OPERATOR
    cache_eligible: bool


_COST_PER_1K = {
    ("anthropic", "claude-sonnet-4-6"): 0.003,
    ("anthropic", "claude-opus-4-7"): 0.015,
    ("nvidia", "nvidia/llama-3.1-nemotron-ultra-253b-v1"): 0.001,
    ("ollama", "deepseek-coder:6.7b"): 0.0,
    ("ollama", "dolphin-mistral"): 0.0,
    ("ollama", "nemotron-3-super:cloud"): 0.0,
    ("openrouter", "liquid/lfm-3-1.7b:free"): 0.0,
}


class LLMDisabled(RuntimeError):
    """A model call was attempted while the engagement runs with the LLM switched off."""


class LLMRouter:
    def __init__(self, settings, event_bus=None, budget=None) -> None:
        self.settings = settings
        self.enabled = bool(getattr(settings, "llm_enabled", True))
        self._event_bus = event_bus
        self.budget = budget  # BudgetService; every provider handed out is wrapped by it

    def budget_halted(self) -> bool:
        """True once the engagement's hard LLM spend limit has been reached."""
        return bool(self.budget is not None and self.budget.halted())

    def route(self, request: RoutingRequest) -> RoutingDecision:
        if not self.enabled:
            raise LLMDisabled("the LLM is switched off for this engagement (llm_enabled=false)")
        decision = self._decide(request)
        if self._event_bus:
            self._event_bus.publish(Event(
                type=LLM_ROUTED,
                engagement_id="",
                publisher="llm_router",
                payload={
                    "task_type": request.task_type,
                    "route": decision.route,
                    "provider": decision.provider,
                    "model": decision.model,
                    "reason": decision.reason,
                    "estimated_cost_usd": decision.estimated_cost_usd,
                },
            ))
        return decision

    def _decide(self, request: RoutingRequest) -> RoutingDecision:
        local_model = getattr(self.settings, "local_reasoning_model", "dolphin-mistral")
        cloud_model = getattr(self.settings, "cloud_model", "gpt-oss:20b-cloud")
        cloud_provider = getattr(self.settings, "cloud_provider", "ollama")
        fallback = getattr(
            getattr(self.settings, "llm", None), "routing", None
        )
        fallback_strategy = getattr(fallback, "default_fallback", "use_local").upper().replace("-", "_")

        def local(reason: str) -> RoutingDecision:
            return RoutingDecision(
                route="LOCAL", provider="ollama", model=local_model, reason=reason,
                estimated_cost_usd=0.0, fallback_strategy=fallback_strategy, cache_eligible=True,
            )

        def cloud(reason: str) -> RoutingDecision:
            cost = self._estimate_cost(cloud_provider, cloud_model, request.prompt_token_estimate)
            return RoutingDecision(
                route="CLOUD", provider=cloud_provider, model=cloud_model, reason=reason,
                estimated_cost_usd=cost, fallback_strategy=fallback_strategy, cache_eligible=False,
            )

        if request.privacy_required:
            return local("privacy_required=True — local only")
        if request.data_sensitivity in ("CONFIDENTIAL", "SECRET"):
            return local(f"data_sensitivity={request.data_sensitivity} — local only")
        if request.latency_requirement == "REALTIME":
            return local("latency_requirement=REALTIME — local preferred")
        if request.task_type == "payload_generation":
            return local("payload_generation — local only")
        if request.task_type == "rank_capabilities":
            return cloud("rank_capabilities — cloud model for better reasoning")
        if request.complexity == "HIGH" and request.data_sensitivity not in ("CONFIDENTIAL", "SECRET"):
            return cloud("complexity=HIGH, not sensitive — cloud")
        if request.prompt_token_estimate > 8000:
            return cloud("prompt_token_estimate > 8000 — cloud")
        if request.task_type == "report_draft":
            return cloud("report_draft — cloud")
        return local("default routing — local")

    def _evaluate_sensitivity(self, request: RoutingRequest) -> str:
        return request.data_sensitivity

    def _estimate_cost(self, provider: str, model: str, tokens: int) -> float:
        rate = _COST_PER_1K.get((provider, model), 0.003)
        return round(rate * tokens / 1000, 6)

    def get_provider(self, route: str):
        """Provider for ``route``, wrapped so every call is budget-checked and accounted."""
        if not self.enabled:
            raise LLMDisabled("the LLM is switched off for this engagement (llm_enabled=false)")
        provider, billable = self._build_provider(route)
        if self.budget is None:
            return provider
        from redops.core.budget import BudgetedProvider
        return BudgetedProvider(provider, self.budget, billable, route)

    def _build_provider(self, route: str):
        """Returns (provider, billable). Only genuine cloud providers are billable."""
        from redops.llm.anthropic_provider import AnthropicProvider
        from redops.llm.ollama_provider import OllamaProvider
        from redops.llm.nvidia_provider import NvidiaProvider
        from redops.llm.openrouter_provider import OpenRouterProvider
        from redops.llm.ollaya_provider import OllayaProvider

        if route == "DECISION":
            # Laya (System 1): always the local Ollama instance, never cloud-routed.
            return OllayaProvider(
                base_url=getattr(self.settings, "ollama_base_url", "http://localhost:11434"),
            ), False

        if route == "CLOUD":
            provider_name = getattr(self.settings, "cloud_provider", "ollama")
            if provider_name == "anthropic":
                return AnthropicProvider(getattr(self.settings, "anthropic_api_key", None)), True
            if provider_name == "nvidia":
                return NvidiaProvider(getattr(self.settings, "nvidia_api_key", None)), True
            if provider_name == "openrouter":
                return OpenRouterProvider(
                    api_key=getattr(self.settings, "openrouter_api_key", None),
                    base_url=getattr(self.settings, "openrouter_base_url", "https://openrouter.ai/api/v1"),
                ), True
            if provider_name == "ollama":
                return OllamaProvider(
                    base_url=getattr(self.settings, "ollama_cloud_base_url", "https://ollama.com"),
                    api_key=getattr(self.settings, "ollama_api_key", None),
                ), True
            # Log warning if cloud_provider is set to something we don't have a dedicated cloud class for
            logger.warning("cloud_provider '%s' not recognized, falling back to local provider", provider_name)

        return OllamaProvider(
            base_url=getattr(self.settings, "ollama_base_url", "http://localhost:11434"),
            num_ctx=getattr(self.settings, "local_context_tokens", None),   # the window the prompt was sized for
        ), False
