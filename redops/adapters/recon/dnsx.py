from __future__ import annotations

import subprocess
from pathlib import Path

from redops.adapters.base import ToolAdapter
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.models.finding import Finding


class DnsxAdapter(ToolAdapter):
    name = "dnsx"
    phase = "recon"
    timeout_seconds = 60

    def __init__(self) -> None:
        self._tool_version = ""
        self._raw_stderr = ""

    def prepare(self) -> None:
        try:
            result = subprocess.run(["dnsx", "-version"], capture_output=True, text=True, timeout=5)
            self._tool_version = (result.stdout or result.stderr).strip().split("\n")[0]
        except FileNotFoundError:
            self._tool_version = "not_found"

    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        input_file = options.get("input_file")
        if input_file:
            command = ["dnsx", "-l", str(input_file), "-resp", "-a", "-cname", "-silent"]
        else:
            command = ["dnsx", "-d", target, "-resp", "-a", "-silent"]
        return subprocess.run(command, capture_output=True, text=True, timeout=self.timeout_seconds, check=False)

    def capture_stdout(self, proc: subprocess.CompletedProcess) -> str:
        return proc.stdout or ""

    def capture_stderr(self, proc: subprocess.CompletedProcess) -> str:
        self._raw_stderr = proc.stderr or ""
        return self._raw_stderr

    def parse(self, raw: str) -> list[dict]:
        results = []
        for line in raw.splitlines():
            cleaned = line.strip()
            if not cleaned:
                continue
            parts = cleaned.replace("[", " ").replace("]", " ").split()
            subdomain = parts[0].lower()
            resolved = [item for item in parts[1:] if item.upper() != "CNAME"]
            results.append({"subdomain": subdomain, "resolved": resolved, "raw": cleaned})
        return results

    def normalize(self, parsed: list[dict]) -> list[dict]:
        return [
            {
                "type": "dns_resolution",
                "value": item["subdomain"],
                "resolved": item["resolved"],
                "confidence": "HIGH" if item["resolved"] else "LOW",
                "raw": item["raw"],
            }
            for item in parsed
        ]

    def produce_findings(self, normalized: list[dict], engagement_id: str) -> list[Finding]:
        return [
            Finding(
                engagement_id=engagement_id,
                phase=self.phase,
                title=item["value"],
                severity="info",
                description=f"DNS resolution confirmed: {', '.join(item.get('resolved', []))}",
                evidence=item,
                type=item["type"],
                target=item["value"],
                producing_tool=self.name,
                tool_version=self._tool_version,
                producing_module="recon",
                raw_output_hash=self.hash_output(item.get("raw", "")),
            )
            for item in normalized
        ]

    def cleanup(self) -> None:
        pass


PluginRegistry.get_instance().register(
    "dns_resolution",
    DnsxAdapter,
    ToolMetadata(
        tool_id="dnsx",
        binary_name="dnsx",
        binary_version="",
        capabilities=["dns_resolution"],
        supported_phases=["recon"],
        input_types=["domain", "subdomain_list"],
        output_schema="dns_resolution_list",
        requirements=[],
        estimated_runtime_s=60,
        risk_level="LOW",
        required_privileges="none",
    ),
)
