from __future__ import annotations

from collections.abc import Callable
from typing import Any

try:
    from redops.adapters.registry import get_adapter
    from redops.models.phase_result import PhaseResult
    from redops.orchestrator.operator_log import OperatorLog
    from redops.orchestrator.scope_gate import ScopeGate
except ImportError:
    from adapters.registry import get_adapter
    from models.phase_result import PhaseResult
    from orchestrator.operator_log import OperatorLog
    from orchestrator.scope_gate import ScopeGate


class ScanningModule:
    phase = "scanning"

    def __init__(
        self,
        scope_gate: ScopeGate,
        operator_log: OperatorLog | None = None,
        log_sink: Callable[[str, str], None] | None = None,
    ) -> None:
        self.scope_gate = scope_gate
        self.operator_log = operator_log
        self.log_sink = log_sink
        self._port_map: dict[str, list[int]] = {}

    def run(self, engagement_id: str, recon_result: PhaseResult, options: dict[str, Any] | None = None) -> PhaseResult:
        options = options or {}
        hosts = self._hosts_from_recon(recon_result)
        findings: list[dict[str, Any]] = []
        raw_outputs: dict[str, str] = {}
        tool_statuses = {"nmap": "skipped", "ffuf": "skipped"}
        failed = False

        nmap_adapter = get_adapter("scanning", "nmap", self.scope_gate)
        for host in hosts:
            result = nmap_adapter.run(host, {"engagement_id": engagement_id, "timing": options.get("timing", "T4")})
            raw_outputs[f"nmap:{host}"] = str(result.data.get("raw_output", ""))
            findings.extend(result.data.get("findings", []))
            failed = failed or not result.success
            ports = nmap_adapter.get_port_map(engagement_id).get(host, [])
            self._log("INFO", f"nmap | host: {host} | open ports: {', '.join(map(str, ports)) if ports else 'none'}")
        self._port_map = nmap_adapter.get_port_map(engagement_id)
        tool_statuses["nmap"] = "failed" if failed else "success"

        if not self._port_map:
            self._log("WARN", "port map empty - downstream modules will have no port context")

        web_hosts = [host for host, ports in self._port_map.items() if 80 in ports or 443 in ports]
        if web_hosts:
            ffuf_adapter = get_adapter("scanning", "ffuf", self.scope_gate)
            result = ffuf_adapter.run(web_hosts[0], {"engagement_id": engagement_id, "hosts": web_hosts, "wordlist": options.get("wordlist")})
            raw_outputs["ffuf"] = str(result.data.get("raw_output", ""))
            findings.extend(result.data.get("findings", []))
            tool_statuses["ffuf"] = "success" if result.success else "failed"
            failed = failed or not result.success
        else:
            tool_statuses["ffuf"] = "skipped"

        status = "partial" if failed else "complete"
        return PhaseResult(
            phase=self.phase,
            success=not failed,
            message=f"scanning {status}",
            data={
                "status": status,
                "findings": findings,
                "port_map": self._port_map,
                "web_hosts": web_hosts,
                "tool_statuses": tool_statuses,
                "raw_outputs": raw_outputs,
            },
        )

    def get_port_map(self) -> dict[str, list[int]]:
        return self._port_map

    def _hosts_from_recon(self, recon_result: PhaseResult) -> list[str]:
        findings = recon_result.data.get("findings", [])
        hosts: set[str] = set()
        for finding in findings:
            if finding.get("type") == "dns_resolution":
                if finding.get("value"):
                    hosts.add(str(finding["value"]))
                for resolved in finding.get("resolved", []):
                    hosts.add(str(resolved))
            elif finding.get("type") == "subdomain" and finding.get("value"):
                hosts.add(str(finding["value"]))
        return sorted(hosts)

    def _log(self, level: str, message: str) -> None:
        if self.operator_log is not None:
            self.operator_log.emit("scanning.module_log", level_name=level, message=message)
        if self.log_sink is not None:
            self.log_sink(level, message)
