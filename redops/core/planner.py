from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from uuid import uuid4

from redops.core.capability_registry import (
    CAPABILITY_REGISTRY,
    get_capability,
    get_unblocked,
)
from redops.core.events import Event, PLAN_GENERATED, TASK_RANKED
from redops.core.opsec import get_policy, OPSEC_LEVELS
from redops.core.target import TARGET_CAPABILITY_MAP

logger = logging.getLogger(__name__)


@dataclass
class Task:
    capability: str
    target: str
    phase: str
    id: str = field(default_factory=lambda: str(uuid4()))
    target_type: str | None = None
    options: dict = field(default_factory=dict)
    priority: int = 0
    parent_task_id: str | None = None
    engagement_id: str = ""
    expected_finding_type: str | None = None


@dataclass
class ExecutionPlan:
    tasks: list[Task]
    parallel_group: "object | None" = None  # ParallelTaskGroup | None
    confidence: float = 0.8
    rationale: str = ""
    gate_required: bool = False
    gate_reason: str | None = None
    capability_reqs: list[str] = field(default_factory=list)
    revisit_phases: list[str] | None = None


@dataclass
class PlannerInput:
    engagement: object
    target_type: str
    objective: "object | None"     # MissionObjective | None
    memory: object
    operator_notes: list[str] = field(default_factory=list)
    engagement_id: str = ""


class Planner:
    def __init__(
        self,
        plugin_registry,
        memory_manager,
        llm_router=None,
        runbook=None,
        event_bus=None,
    ) -> None:
        self._registry = plugin_registry
        self._memory   = memory_manager
        self._router   = llm_router
        self._runbook  = runbook
        self._bus      = event_bus

    def plan(self, input: PlannerInput) -> ExecutionPlan:
        engagement_id = input.engagement_id or getattr(input.engagement, "id", "") or ""
        runbook = self._runbook

        # 1. Which capabilities have completed (have VERIFIED+ findings)?
        completed = self._get_completed_capabilities(engagement_id)

        # 2. Which capabilities are unblocked by the graph?
        unblocked = get_unblocked(completed)

        # 3. Filter: runbook exclusions
        excluded = getattr(runbook, "excluded_capabilities", []) if runbook else []
        unblocked = [c for c in unblocked if c.id not in excluded]

        # 4. Filter: target type validity
        valid_for_target = TARGET_CAPABILITY_MAP.get(input.target_type, [])
        unblocked = [c for c in unblocked if c.id in valid_for_target]

        # 5. Filter: opsec policy
        opsec_level = getattr(runbook, "opsec_level", "NORMAL") if runbook else "NORMAL"
        current_opsec_idx = OPSEC_LEVELS.index(opsec_level)
        unblocked = [
            c for c in unblocked
            if OPSEC_LEVELS.index(c.opsec_min) <= current_opsec_idx
        ]

        # 6. Filter: objective scope
        if input.objective:
            obj_caps = getattr(input.objective, "capabilities", [])
            if obj_caps:
                unblocked = [c for c in unblocked if c.id in obj_caps]

        # 7. Filter: tool installed (registry can resolve)
        opsec_policy = get_policy(opsec_level)
        candidates = [
            c for c in unblocked
            if self._registry.resolve(c.id, input.target_type, opsec_policy) is not None
        ]

        if not candidates:
            plan = ExecutionPlan(
                tasks=[], confidence=0.0,
                rationale="No valid capabilities available for current state",
                gate_required=False,
            )
            self._publish(engagement_id, plan)
            return plan

        # 8. Check gate
        if self._is_gated(input.objective):
            plan = ExecutionPlan(
                tasks=[], confidence=1.0,
                rationale="Objective gate requires operator approval",
                gate_required=True,
                gate_reason=f"Entering: {getattr(input.objective, 'description', '')}",
            )
            self._publish(engagement_id, plan)
            return plan

        # 9. LLM ranks candidates (falls back to index order if no router)
        ranked = self._llm_rank(candidates, input, engagement_id)

        # 10. Build parallel group if top candidates share the same requires
        top = ranked[0]
        parallel_siblings = [
            c for c in ranked[1:]
            if c.parallelisable and top.parallelisable and set(c.requires) == set(top.requires)
        ]

        if parallel_siblings and top.parallelisable:
            from redops.core.execution_engine import ParallelTaskGroup
            group_caps = [top] + parallel_siblings
            tasks = [self._make_task(c, input) for c in group_caps]
            group = ParallelTaskGroup(
                id=str(uuid4()),
                tasks=tasks,
                merge_strategy="union_dedup",
                then=None,
            )
            plan = ExecutionPlan(
                tasks=[],
                parallel_group=group,
                confidence=0.8,
                rationale=f"Parallel group: {[c.id for c in group_caps]}",
                gate_required=False,
            )
        else:
            task = self._make_task(top, input)
            plan = ExecutionPlan(
                tasks=[task],
                parallel_group=None,
                confidence=0.8,
                rationale=getattr(top, "_rank_rationale", top.name),
                gate_required=False,
                capability_reqs=[top.id],
            )

        self._publish(engagement_id, plan)
        return plan

    def _llm_rank(self, candidates, input: PlannerInput, engagement_id: str) -> list:
        """Cloud LLM ranks candidates. Falls back to natural order if unavailable."""
        if not self._router:
            return candidates

        try:
            from redops.core.llm_router import RoutingRequest
            ctx = self._memory.get_planning_context(max_tokens=2000)
            prompt = self._render_ranking_prompt(candidates, input, ctx)

            request = RoutingRequest(
                task_type="rank_capabilities",
                prompt_token_estimate=len(prompt) // 4,
                data_sensitivity="INTERNAL",
                latency_requirement="FAST",
                complexity="MEDIUM",
                privacy_required=False,
                caller="planner",
            )
            decision = self._router.route(request)

            # Only call cloud — local models aren't reliable for structured JSON ranking
            if decision.route != "CLOUD":
                return candidates

            from redops.llm.base import CompletionOptions
            provider = self._make_cloud_provider(decision)
            result = provider.complete(prompt, decision.model, CompletionOptions())

            ranked = self._parse_ranking(result.text, candidates)
            self._bus and self._bus.publish(Event(
                type=TASK_RANKED,
                engagement_id=engagement_id,
                publisher="planner",
                payload={
                    "ranked": [c.id for c in ranked],
                    "rationale": result.text[:200],
                },
            ))
            return ranked
        except Exception as exc:
            logger.warning("LLM ranking failed, using natural order: %s", exc)
            return candidates

    def _render_ranking_prompt(self, candidates, input: PlannerInput, ctx) -> str:
        objective_desc = getattr(input.objective, "description", "unknown objective")
        success_criteria = getattr(input.objective, "success_criteria", [])
        context_text = getattr(ctx, "text", str(ctx))
        cap_list = "\n".join(
            f"  [{i+1}] {c.id} — {c.name} (noise={c.noise_level}, phase={c.phase})"
            for i, c in enumerate(candidates)
        )
        return (
            f"Goal: {getattr(input.engagement, 'goal_description', 'Pentest engagement')}\n"
            f"Active objective: {objective_desc}\n"
            f"Success criteria remaining: {success_criteria}\n"
            f"Target type: {input.target_type}\n"
            f"Current findings summary:\n{context_text}\n\n"
            f"Candidate capabilities:\n{cap_list}\n\n"
            f"Rank by expected value toward the objective's success criteria.\n"
            f'Return JSON: {{"ranked": [1,2,3], "rationale": ["reason1","reason2","reason3"]}}'
        )

    def _make_cloud_provider(self, decision):
        if decision.provider == "ollama":
            from redops.llm.ollama_provider import OllamaProvider
            base_url = getattr(self._router.settings, "ollama_base_url", "http://host.docker.internal:11434")
            return OllamaProvider(base_url)
        if decision.provider == "nvidia":
            from redops.llm.nvidia_provider import NvidiaProvider
            return NvidiaProvider(getattr(self._router.settings, "nvidia_api_key", None))
        from redops.llm.anthropic_provider import AnthropicProvider
        return AnthropicProvider(getattr(self._router.settings, "anthropic_api_key", None))

    def _parse_ranking(self, text: str, candidates: list) -> list:
        try:
            start = text.find("{")
            end = text.rfind("}") + 1
            data = json.loads(text[start:end])
            indices = [int(i) - 1 for i in data.get("ranked", [])]
            rationales = data.get("rationale", [])
            ranked = []
            for i, idx in enumerate(indices):
                if 0 <= idx < len(candidates):
                    cap = candidates[idx]
                    cap._rank_rationale = rationales[i] if i < len(rationales) else cap.name
                    ranked.append(cap)
            remaining = [c for j, c in enumerate(candidates) if j not in set(indices)]
            return ranked + remaining
        except Exception:
            return candidates

    def _get_completed_capabilities(self, engagement_id: str) -> list[str]:
        """
        A capability is 'completed' for graph traversal purposes if it has run
        successfully at least once this engagement. Finding state governs evidence
        quality; capability runs govern graph traversal — these are distinct concerns.
        """
        return self._memory.get_completed_capabilities(engagement_id)

    def _make_task(self, cap, input: PlannerInput) -> Task:
        target = getattr(input.engagement, "target", "") or getattr(input.engagement, "name", "")
        engagement_id = input.engagement_id or getattr(input.engagement, "id", "")
        options = self._build_options(cap, target, engagement_id)
        return Task(
            id=str(uuid4()),
            capability=cap.id,
            target=target,
            target_type=input.target_type,
            phase=cap.phase,
            priority=1,
            engagement_id=engagement_id,
            options=options,
            expected_finding_type=cap.finding_types[0] if cap.finding_types else None,
        )

    def _build_options(self, cap, target: str, engagement_id: str) -> dict:
        """Populate task options from prior findings where the capability needs them."""
        options: dict = {}
        if cap.id == "web_path_discovery":
            # Find the lowest numbered HTTP port from port_scan findings
            port_findings = self._memory.get_findings(
                engagement_id=engagement_id,
                filters={"type": "open_port"},
            )
            http_ports = sorted([
                int(getattr(f, "port", 0)) for f in port_findings
                if getattr(f, "port", None)
                and getattr(f, "evidence", {}).get("service", "") in ("http", "http-alt", "")
                and int(getattr(f, "port", 0)) not in (443, 8443)
            ])
            if http_ports:
                options["port"] = http_ports[0]

        elif cap.id == "cve_correlation":
            # Pass service/version tuples from port_scan findings for NVD lookup
            port_findings = self._memory.get_findings(
                engagement_id=engagement_id,
                filters={"type": "open_port"},
            )
            services = []
            for f in port_findings:
                ev = getattr(f, "evidence", {}) or {}
                svc = ev.get("service", "")
                ver = ev.get("version", "")
                if svc:
                    services.append({"service": svc, "version": ver})
            options["services"] = services

        elif cap.id == "exploitation":
            # Pass the first discovered web path and port for sqlmap
            port_findings = self._memory.get_findings(
                engagement_id=engagement_id,
                filters={"type": "open_port"},
            )
            http_ports = sorted([
                int(getattr(f, "port", 0)) for f in port_findings
                if getattr(f, "port", None)
                and getattr(f, "evidence", {}).get("service", "") in ("http", "http-alt", "")
                and int(getattr(f, "port", 0)) not in (443, 8443)
            ])
            if http_ports:
                options["port"] = http_ports[0]
            path_findings = self._memory.get_findings(
                engagement_id=engagement_id,
                filters={"type": "web_path"},
            )
            if path_findings:
                ev = getattr(path_findings[0], "evidence", {}) or {}
                options["path"] = ev.get("path", "/")

        return options

    def _is_gated(self, objective) -> bool:
        return (
            objective is not None
            and getattr(objective, "gate", False)
            and getattr(objective, "status", "") == "PENDING"
        )

    def _publish(self, engagement_id: str, plan: ExecutionPlan) -> None:
        if self._bus:
            self._bus.publish(Event(
                type=PLAN_GENERATED,
                engagement_id=engagement_id,
                publisher="planner",
                payload={
                    "task_count": len(plan.tasks),
                    "has_parallel_group": plan.parallel_group is not None,
                    "gate_required": plan.gate_required,
                    "confidence": plan.confidence,
                    "rationale": plan.rationale,
                },
            ))

    # ── Legacy compat for agent_loop (observe, should_revisit_phase, confidence_sufficient) ──

    def observe(self, event: Event):
        from redops.core.memory_manager import Observation
        interesting = {"FindingCreated", "HostDiscovered", "PortMapUpdated", "PhaseCompleted"}
        if event.type not in interesting:
            return None
        return Observation(
            source=event.publisher,
            content=event.payload,
            timestamp=event.timestamp,
            phase=event.payload.get("phase", ""),
        )

    def should_revisit_phase(self, phase: str, new_finding) -> bool:
        confidence = getattr(new_finding, "confidence", None) or (
            new_finding.get("confidence") if isinstance(new_finding, dict) else None
        )
        return str(confidence).upper() == "LOW" if confidence else False

    def confidence_sufficient(self, phase: str, findings: list) -> bool:
        if not findings:
            return False
        high = sum(
            1 for f in findings
            if str(getattr(f, "confidence", None) or "").upper() in ("HIGH", "MEDIUM")
        )
        return high / len(findings) >= 0.5
