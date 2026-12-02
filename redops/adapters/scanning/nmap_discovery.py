from __future__ import annotations

import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from uuid import uuid4

from redops.adapters.base import ToolAdapter
from redops.adapters.results import ErrorKind
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.models.finding import Finding


class NmapDiscoveryAdapter(ToolAdapter):
    """Host discovery (ping sweep, no port scan) over a CIDR range via ``nmap -sn``."""

    name = "nmap_discovery"
    phase = "scanning"
    timeout_seconds = 300

    def __init__(self) -> None:
        self._output_path: Path | None = None
        self._tool_version = ""
        self._raw_stdout = ""

    def prepare(self) -> None:
        try:
            result = subprocess.run(["nmap", "--version"], capture_output=True, text=True, timeout=5)
            self._tool_version = (result.stdout or "").strip().split("\n")[0]
        except FileNotFoundError:
            self._tool_version = "not_found"

    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        engagement_id = str(options.get("engagement_id", uuid4().hex[:8])).replace("/", "_").replace("\\", "_")
        safe = "".join(c if c.isalnum() or c in ".-" else "_" for c in target)
        self._output_path = Path(tempfile.gettempdir()) / f"nmap_sn_{engagement_id}_{safe}.xml"
        command = ["nmap", "-sn", "-T4", "-oX", str(self._output_path), target]
        return self.run_command(command)

    def capture_stdout(self, proc: subprocess.CompletedProcess) -> str:
        if self._output_path and self._output_path.exists():
            self._raw_stdout = self._output_path.read_text(encoding="utf-8")
        else:
            self._raw_stdout = proc.stdout or ""
        return self._raw_stdout

    def capture_stderr(self, proc: subprocess.CompletedProcess) -> str:
        return proc.stderr or ""

    def parse(self, raw: str) -> list[dict]:
        if not raw.strip():
            return []
        try:
            root = ET.fromstring(raw)
        except ET.ParseError as exc:
            self.report.mark_output_unusable(ErrorKind.PARSE, f"nmap XML could not be parsed: {exc}")
            return []
        results = []
        for host in root.findall("host"):
            status = host.find("status")
            if status is None or status.get("state") != "up":
                continue
            ip = ""
            for address in host.findall("address"):
                if address.get("addrtype", "ipv4") in ("ipv4", "ipv6"):
                    ip = address.get("addr", "")
                    break
            if not ip:
                continue
            hostname_node = host.find("./hostnames/hostname")
            hostname = hostname_node.get("name", "") if hostname_node is not None else ""
            results.append({"ip": ip, "hostname": hostname})
        return results

    def normalize(self, parsed: list[dict]) -> list[dict]:
        return [
            {
                "type": "live_host",
                "value": host["hostname"] or host["ip"],
                "ip": host["ip"],
                "hostname": host["hostname"],
                "confidence": "HIGH",
            }
            for host in parsed
        ]

    def produce_findings(self, normalized: list[dict], engagement_id: str) -> list[Finding]:
        return [
            Finding(
                engagement_id=engagement_id,
                phase=self.phase,
                title=f"Live host {item['value']}",
                severity="info",
                description=f"Host {item['ip']} responded to discovery",
                evidence=item,
                type=item["type"],
                target=item["value"],
                producing_tool=self.name,
                tool_version=self._tool_version,
                producing_module="scanning",
                raw_output_hash=self.hash_output(self._raw_stdout),
            )
            for item in normalized
        ]

    def cleanup(self) -> None:
        if self._output_path:
            self._output_path.unlink(missing_ok=True)
            self._output_path = None


PluginRegistry.get_instance().register(
    "host_discovery",
    NmapDiscoveryAdapter,
    ToolMetadata(
        tool_id="nmap_discovery",
        binary_name="nmap",
        binary_version="",
        capabilities=["host_discovery"],
        supported_phases=["scanning"],
        input_types=["cidr", "ip"],
        output_schema="live_host_result",
        requirements=[],
        estimated_runtime_s=60,
        risk_level="LOW",
        required_privileges="none",
    ),
)
