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

# NSE scripts make the port scan slow (wildcards like http-* run dozens of probes).
# Off by default: service detection (-sV) still runs and web discovery covers HTTP.
ENABLE_NSE_SCRIPTS = False


class NmapAdapter(ToolAdapter):
    name = "nmap"
    phase = "scanning"
    timeout_seconds = 600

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
        self._output_path = Path(tempfile.gettempdir()) / f"nmap_{engagement_id}_{safe}.xml"
        timing = str(options.get("timing", "T4")).lstrip("-")
        ports = str(options.get("ports", "-")).strip()
        scripts = str(options.get("scripts", "")).strip()
        # "-" / empty means "all ports" (slow). Use nmap's top-1000 list instead;
        # explicit port specs from the operator or the policy are used as given.
        if ports in ("", "-"):
            port_args = ["--top-ports", "1000"]
        else:
            port_args = [f"-p{ports}"]
        command = ["nmap", "-sV", f"-{timing}", *port_args, "--open", "-oX", str(self._output_path)]
        if scripts and ENABLE_NSE_SCRIPTS:
            # Bound each NSE script so wildcard families (e.g. http-*) can't stall the scan.
            command += [f"--script={scripts}", "--script-timeout", "30s"]
        command.append(target)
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
            address = host.find("address")
            ip = address.get("addr", "") if address is not None else ""
            hostname_node = host.find("./hostnames/hostname")
            hostname = hostname_node.get("name", "") if hostname_node is not None else ""
            open_ports = []
            for port in host.findall("./ports/port"):
                state_node = port.find("state")
                if state_node is None or state_node.get("state") != "open":
                    continue
                service_node = port.find("service")
                open_ports.append({
                    "port": int(port.get("portid", "0")),
                    "protocol": port.get("protocol", "tcp"),
                    "service": service_node.get("name", "") if service_node is not None else "",
                    "version": self._service_version(service_node),
                    "cpe": self._service_cpes(service_node),
                })
            if open_ports:
                results.append({"ip": ip, "hostname": hostname, "open_ports": open_ports})
        return results

    def normalize(self, parsed: list[dict]) -> list[dict]:
        normalized = []
        for host in parsed:
            for port_info in host["open_ports"]:
                entry = {
                    "type": "open_port",
                    "value": host["hostname"] or host["ip"],
                    "ip": host["ip"],
                    "port": port_info["port"],
                    "protocol": port_info["protocol"],
                    "service": port_info["service"],
                    "version": port_info["version"],
                    "confidence": "HIGH",
                }
                if port_info.get("cpe"):
                    entry["cpe"] = port_info["cpe"]  # lets CVE correlation match the product, not words
                normalized.append(entry)
        return normalized

    def produce_findings(self, normalized: list[dict], engagement_id: str) -> list[Finding]:
        return [
            Finding(
                engagement_id=engagement_id,
                phase=self.phase,
                title=f"{item['value']}:{item['port']}/{item['protocol']} ({item['service']})",
                severity="info",
                description=f"Open port {item['port']} — {item['service']} {item['version']}".strip(),
                evidence=item,
                type=item["type"],
                target=item["value"],
                producing_tool=self.name,
                tool_version=self._tool_version,
                producing_module="scanning",
                port=item["port"],
                raw_output_hash=self.hash_output(self._raw_stdout),
            )
            for item in normalized
        ]

    def cleanup(self) -> None:
        if self._output_path:
            self._output_path.unlink(missing_ok=True)
            self._output_path = None

    @staticmethod
    def _service_cpes(service_node) -> list[str]:
        if service_node is None:
            return []
        return [c.text.strip() for c in service_node.findall("cpe") if c.text and c.text.strip()]

    def _service_version(self, service_node) -> str:
        if service_node is None:
            return ""
        parts = [service_node.get("product", ""), service_node.get("version", ""), service_node.get("extrainfo", "")]
        return " ".join(p for p in parts if p)


PluginRegistry.get_instance().register(
    "port_scan",
    NmapAdapter,
    ToolMetadata(
        tool_id="nmap",
        binary_name="nmap",
        binary_version="",
        capabilities=["port_scan"],
        supported_phases=["scanning"],
        input_types=["ip", "domain"],
        output_schema="port_scan_result",
        requirements=[],
        estimated_runtime_s=600,
        risk_level="MEDIUM",
        required_privileges="none",
    ),
)
