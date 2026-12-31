from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class LLMRoutingConfig(BaseModel):
    default_fallback: str = "use_local"
    max_cloud_cost_per_engagement_usd: float = 5.00


class LLMConfig(BaseModel):
    routing: LLMRoutingConfig = Field(default_factory=LLMRoutingConfig)


class MemoryConfig(BaseModel):
    sqlite_path: str = "./data/engagement.db"
    knowledge_db_path: str = "./data/knowledge.db"
    context_cache_max_tokens: int = 4000


class PlannerConfig(BaseModel):
    confidence_threshold: float = 0.7
    max_loop_iterations: int = 50
    max_tool_calls: int = 100
    revisit_threshold: float = 0.3


class CostTrackerConfig(BaseModel):
    warn_at_usd: float = 3.00
    halt_at_usd: float = 5.00
    # Charged per 1k tokens for a cloud model with no known price (conservative).
    unknown_model_usd_per_1k: float = 0.015
    # Non-zero to count local inference (e.g. GPU time) against the budget.
    local_usd_per_1k: float = 0.0
    # Extra prices: {"provider:model": [in_per_1k, out_per_1k]}.
    model_prices: dict[str, list[float]] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check_limits(self):
        if not self.halt_at_usd > 0:
            raise ValueError("cost_tracker.halt_at_usd must be greater than 0")
        if not 0 <= self.warn_at_usd <= self.halt_at_usd:
            raise ValueError("cost_tracker.warn_at_usd must be between 0 and halt_at_usd")
        return self


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="REDOPS_", extra="ignore")

    database_path: str = "redops.sqlite3"
    config_yaml_path: str = "config.yaml"
    operator_log_path: str = "operator.log.jsonl"
    # One folder per engagement under this directory: report.md, findings.json, summary.json.
    reports_dir: str = "engagements"
    ollama_base_url: str = "http://localhost:11434"
    ollama_cloud_base_url: str = "https://ollama.com"
    local_code_model: str = "deepseek-coder:6.7b"
    local_reasoning_model: str = "llama3.1:latest"
    cloud_model: str = "liquid/lfm-3-1.7b:free"
    cloud_provider: str = "openrouter"
    # Context windows by exact model name, for models the built-in table does not know
    # (REDOPS_MODEL_CONTEXT_WINDOWS='{"my-model": 32768}'). Unknown models are assumed to have 8192.
    model_context_windows: dict[str, int] = Field(default_factory=dict)
    # The context length asked of the local server (Ollama) on every request, and the window the agent sizes
    # its prompt for. 32768 is what Ollama itself uses at 24 to 48 GiB of VRAM; on a smaller GPU lower it
    # (the server's own default is 4096 below 24 GiB). Keep equal to llm.model_profile.DEFAULT_LOCAL_WINDOW.
    local_context_tokens: int = 32768
    # Tokens of findings and history the agent may show the model per call. Unset = a share of the window.
    context_budget_tokens: int | None = None
    context_share: float = 0.25
    # Knowledge packs (docs/knowledge-packs.md) shown to the model, comma separated: REDOPS_KNOWLEDGE_PACKS=a,b
    knowledge_packs: str = ""
    anthropic_api_key: str | None = Field(default=None, repr=False)
    nvidia_api_key: str | None = Field(default=None, repr=False)
    ollama_api_key: str | None = Field(default=None, repr=False)
    openrouter_api_key: str | None = Field(default=None, repr=False)
    openrouter_base_url: str = "https://openrouter.ai/api/v1"
    llm_cloud_fallback_policy: str = "warn_and_fallback"
    # False (REDOPS_LLM_ENABLED=false or `--no-llm`): no model is built or called. Goal text is
    # ignored, objectives come from the runbook templates and the planner keeps its default order.
    llm_enabled: bool = True
    # Let the model propose new workflow files. A proposal is only saved; it cannot run until the operator
    # approves it with `redops workflow approve`. Off unless you switch it on.
    workflow_proposals_enabled: bool = False
    # Let the model record a finding the tools did not confirm: it must cite tool-produced findings as evidence and
    # say why it is valid; it is stored flagged as a model suggestion, unconfirmed. Turn off to hide the option.
    model_findings_enabled: bool = True
    phase_failure_policy: str = "halt"
    scope_enforce_ports: bool = True
    # Passive traffic analyzer: seconds with no captured request for the target before
    # the operator is asked what to do, and how often the proxy is polled meanwhile.
    capture_silence_threshold_s: float = Field(default=120.0, ge=0)
    capture_poll_interval_s: float = Field(default=10.0, gt=0)
    # Once traffic for the target flows, how long one run keeps watching the capture
    # (it stops earlier when the capture is silent for the threshold above).
    capture_watch_s: float = Field(default=600.0, ge=0)
    gated_phases: tuple[str, ...] = (
        "vulnerability_analysis",
        "exploitation",
        "post_exploitation",
    )
    llm: LLMConfig = Field(default_factory=LLMConfig)
    memory: MemoryConfig = Field(default_factory=MemoryConfig)
    planner: PlannerConfig = Field(default_factory=PlannerConfig)
    cost_tracker: CostTrackerConfig = Field(default_factory=CostTrackerConfig)

    @classmethod
    def load(cls, config_path: str | Path | None = None) -> "Settings":
        base = cls()
        yaml_path = Path(config_path or base.config_yaml_path)
        if not yaml_path.exists():
            return base
        with yaml_path.open("r", encoding="utf-8") as handle:
            raw: dict[str, Any] = yaml.safe_load(handle) or {}
        # filter to only top-level scalar keys to avoid nested model confusion
        scalar_keys = {k: v for k, v in raw.items() if not isinstance(v, dict)}
        return cls(**scalar_keys)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings.load()
