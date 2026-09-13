"""
WorkflowEngine — LLM-driven goal decomposition.

Replaces the static OBJECTIVE_TEMPLATE_MAP lookup in start_engagement().
Given an operator's goal string, it calls the cloud LLM to produce 2-5
concrete objectives in priority order, then persists them to the kernel's
WorkflowStore.

Falls back to OBJECTIVE_TEMPLATE_MAP when:
  - No LLM is configured / reachable
  - Goal decomposition fails (malformed JSON, timeout, etc.)
"""
from __future__ import annotations

import json
import logging

from redops.kernel.workflow import WorkflowObjective, WorkflowState, WorkflowStore

logger = logging.getLogger(__name__)

_SYSTEM = (
    "You are a senior penetration tester. Your job is to decompose a red-team engagement "
    "goal into 2-5 concrete, ordered objectives that an AI agent can execute."
)

_DECOMPOSE_TEMPLATE = """\
Engagement goal: "{goal}"
Target: {target} (type: {target_type})
Runbook: {runbook_id}
Available tool categories: {tool_categories}

Decompose this goal into 2-5 concrete objectives in priority order.
Each objective must specify which tool categories to use and a clear completion criterion.

Gates (human approval required before running): exploitation, post_exploitation

Return ONLY valid JSON — no markdown fences, no explanation:
[
  {{
    "id": "obj-1",
    "description": "...",
    "tool_categories": ["scanner"],
    "done_when": "...",
    "requires_gate": false
  }}
]
"""

_TOOL_CATEGORIES = ["scanner", "browser", "http", "shell", "knowledge", "vault"]


class WorkflowEngine:
    """LLM-driven goal decomposition with template fallback."""

    def __init__(self, llm_router, settings) -> None:
        self._router = llm_router
        self._settings = settings

    def decompose_goal(
        self,
        goal: str,
        target: str,
        target_type: str,
        runbook_id: str,
    ) -> list[WorkflowObjective]:
        """
        Returns ordered WorkflowObjective list.
        Falls back to empty list (caller should then use template map).
        """
        if not self._router:
            return []
        try:
            return self._llm_decompose(goal, target, target_type, runbook_id)
        except Exception as exc:
            logger.warning("WorkflowEngine LLM decomposition failed, using template fallback: %s", exc)
            return []

    def _llm_decompose(
        self, goal: str, target: str, target_type: str, runbook_id: str,
    ) -> list[WorkflowObjective]:
        from redops.core.llm_router import RoutingRequest
        from redops.llm.base import CompletionOptions

        prompt = _DECOMPOSE_TEMPLATE.format(
            goal=goal,
            target=target,
            target_type=target_type,
            runbook_id=runbook_id,
            tool_categories=", ".join(_TOOL_CATEGORIES),
        )

        request = RoutingRequest(
            task_type="goal_decomposition",
            prompt_token_estimate=len(prompt) // 4,
            data_sensitivity="INTERNAL",
            latency_requirement="FAST",
            complexity="HIGH",
            privacy_required=False,
            caller="workflow_engine",
        )
        decision = self._router.route(request)

        if decision.route != "CLOUD":
            logger.info("WorkflowEngine: no cloud route available, skipping LLM decomposition")
            return []

        provider = self._make_provider(decision)
        result = provider.complete(
            prompt,
            decision.model,
            CompletionOptions(max_tokens=1200, temperature=0.2, system_prompt=_SYSTEM),
        )

        objectives = self._parse_objectives(result.text)
        if objectives:
            logger.info(
                "WorkflowEngine: decomposed goal into %d objectives via LLM", len(objectives)
            )
            for obj in objectives:
                logger.info("  [WF] %s: %s", obj.id, obj.description)
        return objectives

    def _parse_objectives(self, text: str) -> list[WorkflowObjective]:
        start = text.find("[")
        end = text.rfind("]") + 1
        if start == -1 or end == 0:
            return []
        raw = json.loads(text[start:end])
        objectives = []
        for i, item in enumerate(raw):
            obj = WorkflowObjective(
                id=item.get("id", f"obj-{i+1}"),
                description=item.get("description", ""),
                tool_categories=item.get("tool_categories", []),
                done_when=item.get("done_when", ""),
                requires_gate=bool(item.get("requires_gate", False)),
                status="pending",
            )
            objectives.append(obj)
        # First objective is active
        if objectives:
            objectives[0].status = "active"
        return objectives

    def _make_provider(self, decision):
        if decision.provider == "ollama":
            from redops.llm.ollama_provider import OllamaProvider
            base_url = getattr(self._settings, "ollama_base_url", "http://localhost:11434")
            return OllamaProvider(base_url)
        if decision.provider == "nvidia":
            from redops.llm.nvidia_provider import NvidiaProvider
            return NvidiaProvider(getattr(self._settings, "nvidia_api_key", None))
        from redops.llm.anthropic_provider import AnthropicProvider
        return AnthropicProvider(getattr(self._settings, "anthropic_api_key", None))

    def check_objective_done(
        self,
        objective: WorkflowObjective,
        planning_context: str,
        goal: str,
    ) -> tuple[bool, str]:
        """
        Ask LLM whether the current objective is done based on known facts.
        Returns (is_done, summary).
        Falls back to False (let normal criteria check decide).
        """
        if not self._router:
            return False, ""
        try:
            return self._llm_check_done(objective, planning_context, goal)
        except Exception as exc:
            logger.warning("WorkflowEngine: objective-done check failed: %s", exc)
            return False, ""

    def _llm_check_done(
        self, objective: WorkflowObjective, context: str, goal: str,
    ) -> tuple[bool, str]:
        from redops.core.llm_router import RoutingRequest
        from redops.llm.base import CompletionOptions

        prompt = (
            f"Engagement goal: {goal}\n"
            f"Objective: {objective.description}\n"
            f"Done when: {objective.done_when}\n\n"
            f"Current known facts:\n{context}\n\n"
            f"Is this objective complete? Answer JSON only:\n"
            f'{{"done": true/false, "summary": "one sentence"}}'
        )
        request = RoutingRequest(
            task_type="rank_capabilities",
            prompt_token_estimate=len(prompt) // 4,
            data_sensitivity="INTERNAL",
            latency_requirement="FAST",
            complexity="MEDIUM",
            privacy_required=False,
            caller="workflow_engine",
        )
        decision = self._router.route(request)
        if decision.route != "CLOUD":
            return False, ""

        provider = self._make_provider(decision)
        result = provider.complete(
            prompt, decision.model, CompletionOptions(max_tokens=200, temperature=0.1),
        )
        start = result.text.find("{")
        end = result.text.rfind("}") + 1
        data = json.loads(result.text[start:end])
        return bool(data.get("done", False)), data.get("summary", "")
