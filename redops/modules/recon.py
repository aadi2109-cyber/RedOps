from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

try:
    from redops.adapters.registry import get_adapter
    from redops.models.engagement import Engagement
    from redops.models.phase_result import PhaseResult
    from redops.orchestrator.llm_router import LLMRouter
    from redops.orchestrator.operator_log import OperatorLog
    from redops.orchestrator.scope_gate import ScopeGate
except ImportError:
    from adapters.registry import get_adapter
    from models.engagement import Engagement
    from models.phase_result import PhaseResult
    from orchestrator.llm_router import LLMRouter
    from orchestrator.operator_log import OperatorLog
    from orchestrator.scope_gate import ScopeGate


class ReconModule:
    phase = "recon"

    def __init__(self, scope_gate: ScopeGate, llm_router: LLMRouter, operator_log: OperatorLog) -> None:
        self.scope_gate = scope_gate
        self.llm_router = llm_router
        self.operator_log = operator_log

    def run(self, engagement: Engagement) -> PhaseResult:
        target = self._engagement_target(engagement)
        engagement_id = getattr(engagement, "engagement_id", "unknown")
        tool_statuses = {"subfinder": "skipped", "amass": "skipped", "dnsx": "skipped"}
        raw_outputs: dict[str, str] = {}
        tool_findings: dict[str, list[dict[str, Any]]] = {}
        temp_input = Path(tempfile.gettempdir()) / f"dnsx_input_{engagement_id}.txt"
        any_failed = False

        try:
            for tool in ("subfinder", "amass"):
                result = self._run_adapter(tool, target, {"engagement_id": engagement_id})
                raw_outputs[tool] = str(result.data.get("raw_output", ""))
                tool_findings[tool] = list(result.data.get("findings", []))
                tool_statuses[tool] = "success" if result.success else "failed"
                any_failed = any_failed or not result.success

            subdomains = self._dedupe_subdomains(tool_findings)
            temp_input.write_text("\n".join(item["value"] for item in subdomains), encoding="utf-8")

            if subdomains:
                result = self._run_adapter("dnsx", target, {"engagement_id": engagement_id, "input_file": temp_input})
                raw_outputs["dnsx"] = str(result.data.get("raw_output", ""))
                tool_findings["dnsx"] = list(result.data.get("findings", []))
                tool_statuses["dnsx"] = "success" if result.success else "failed"
                any_failed = any_failed or not result.success
            else:
                tool_statuses["dnsx"] = "skipped"
                tool_findings["dnsx"] = []

            dns_findings = self._dedupe_dns(tool_findings.get("dnsx", []))
            findings = subdomains + dns_findings
            llm_summary, llm_raw = self._summarize(target, engagement_id, subdomains, dns_findings)
            status = "partial" if any_failed else "complete"
            data = {
                "status": status,
                "findings": findings,
                "llm_summary": llm_summary,
                "tool_statuses": tool_statuses,
                "raw_outputs": raw_outputs,
            }
            if llm_raw is not None:
                data["llm_raw"] = llm_raw
            return PhaseResult(phase=self.phase, success=not any_failed, message=f"recon {status}", data=data)
        finally:
            temp_input.unlink(missing_ok=True)

    def _run_adapter(self, tool: str, target: str, options: dict[str, Any]) -> PhaseResult:
        adapter = get_adapter("recon", tool, self.scope_gate)
        try:
            return adapter.run(target, options)
        except Exception as exc:
            self.operator_log.emit(
                "recon.tool_failed",
                tool=tool,
                target=target,
                error_type=exc.__class__.__name__,
                error=str(exc),
            )
            return PhaseResult(
                phase=self.phase,
                success=False,
                message=str(exc),
                data={"tool": tool, "raw_output": "", "findings": [], "status": "failed"},
            )

    def _dedupe_subdomains(self, tool_findings: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
        merged: dict[str, set[str]] = {}
        for tool in ("subfinder", "amass"):
            for finding in tool_findings.get(tool, []):
                if finding.get("type") != "subdomain":
                    continue
                value = str(finding.get("value", "")).strip().lower()
                if value:
                    merged.setdefault(value, set()).add(tool)
        return [
            {"type": "subdomain", "value": value, "source": sorted(sources)}
            for value, sources in sorted(merged.items())
        ]

    def _dedupe_dns(self, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        merged: dict[str, dict[str, Any]] = {}
        for finding in findings:
            value = str(finding.get("value", "")).strip().lower()
            if not value:
                continue
            current = merged.setdefault(
                value,
                {"type": "dns_resolution", "value": value, "resolved": [], "source": ["dnsx"], "raw": []},
            )
            current["resolved"] = sorted(set(current["resolved"]) | set(finding.get("resolved", [])))
            if finding.get("raw"):
                current["raw"].append(finding["raw"])
        return [merged[key] for key in sorted(merged)]

    def _summarize(
        self,
        target: str,
        engagement_id: str,
        subdomains: list[dict[str, Any]],
        dns_findings: list[dict[str, Any]],
    ) -> tuple[dict[str, Any] | None, str | None]:
        subdomain_list = "\n".join(item["value"] for item in subdomains) or "(none)"
        dns_list = "\n".join(f"{item['value']}: {', '.join(item.get('resolved', []))}" for item in dns_findings) or "(none)"
        prompt = f"""You are a red team operator analyzing reconnaissance output for an authorized engagement.

Target: {target}
Engagement ID: {engagement_id}

Discovered subdomains ({len(subdomains)} total, deduplicated):
{subdomain_list}

DNS resolutions:
{dns_list}

Your task:
1. Identify the highest-value subdomains for further investigation (admin panels, APIs, dev/staging environments, internal-facing services)
2. Note any interesting DNS patterns (wildcards, CNAMEs pointing to third-party services, dangling DNS)
3. Estimate the attack surface size (small / medium / large) with one-sentence justification

Respond in this exact JSON format:
{{
  "high_value_targets": ["subdomain1", "subdomain2"],
  "dns_observations": ["observation1", "observation2"],
  "attack_surface_size": "small|medium|large",
  "surface_justification": "string",
  "summary": "2-3 sentence operator-facing summary"
}}"""
        self.operator_log.emit(
            "llm.recon_summarization",
            task="recon_summarization",
            route="local",
            model="dolphin-mistral",
            target=target,
        )
        raw = self.llm_router.complete("summarize_recon", prompt)
        try:
            return json.loads(raw), None
        except json.JSONDecodeError:
            self.operator_log.emit(
                "llm.recon_summarization_parse_failed",
                task="recon_summarization",
                route="local",
                model="dolphin-mistral",
                target=target,
            )
            return None, raw

    def _engagement_target(self, engagement: Engagement) -> str:
        target = getattr(engagement, "target", None) or getattr(engagement, "name", None)
        if not target:
            raise ValueError("Engagement target is required for recon.")
        return str(target)
