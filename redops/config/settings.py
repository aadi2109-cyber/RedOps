from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field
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


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="REDOPS_", extra="ignore")

    database_path: str = "redops.sqlite3"
    config_yaml_path: str = "config.yaml"
    operator_log_path: str = "operator.log.jsonl"
    ollama_base_url: str = "http://localhost:11434"
    ollama_cloud_base_url: str = "https://ollama.com"
    local_code_model: str = "deepseek-coder:6.7b"
    local_reasoning_model: str = "llama3.1:latest"
    cloud_model: str = "liquid/lfm-3-1.7b:free"
    cloud_provider: str = "openrouter"
    anthropic_api_key: str | None = Field(default=None, repr=False)
    nvidia_api_key: str | None = Field(default=None, repr=False)
    ollama_api_key: str | None = Field(default=None, repr=False)
    openrouter_api_key: str | None = Field(default=None, repr=False)
    openrouter_base_url: str = "https://openrouter.ai/api/v1"
    llm_cloud_fallback_policy: str = "warn_and_fallback"
    phase_failure_policy: str = "halt"
    scope_enforce_ports: bool = True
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
