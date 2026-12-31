from __future__ import annotations

import json
import subprocess

from redops.adapters.base import ToolAdapter
from redops.adapters.results import ErrorKind
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.models.finding import Finding

_PORT_SPEC_CHARS = set("0123456789,-")


class NaabuAdapter(ToolAdapter):
    """Alternate fast TCP port scanner (ProjectDiscovery), picked over rustscan with
    "use": "naabu". No nmap hand-off: findings carry no service/version/CPE."""

    name = "naabu"
    phase = "scanning"
    timeout_seconds = 300

    def __init__(self) -> None:
        self._tool_version = ""
        self._raw_stdout = ""

    def prepare(self) -> None:
        try:
            result = subprocess.run(["naabu", "-version"], capture_output=True, text=True, timeout=5)
            raw = (result.stdout or result.stderr).strip()
            self._tool_version = raw.splitlines()[0] if raw else "unknown"
        except FileNotFoundError:
            self._tool_version = "not_found"

    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        ports = str(options.get("ports", options.get("port", "-"))).strip()
        command = ["naabu", "-host", target, "-json", "-silent"]
        if ports and ports != "-":
            if set(ports) - _PORT_SPEC_CHARS:
                raise ValueError(f"invalid port specification: {ports!r}")
            command += ["-p", ports]
        else:
            command += ["-top-ports", "1000"]
        return self.run_command(command)

    def capture_stdout(self, proc: subprocess.CompletedProcess) -> str:
        self._raw_stdout = proc.stdout or ""
        return self._raw_stdout

    def capture_stderr(self, proc: subprocess.CompletedProcess) -> str:
        return proc.stderr or ""

    def parse(self, raw: str) -> list[dict]:
        results = []
        bad_lines = 0
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                bad_lines += 1
                continue
            if isinstance(item, dict) and item.get("port"):
                results.append(item)
            else:
                bad_lines += 1
        if bad_lines and not results:
            self.report.mark_output_unusable(ErrorKind.PARSE, "naabu output contained no valid JSON")
        return results

    def normalize(self, parsed: list[dict]) -> list[dict]:
        return [
            {
                "type": "open_port",
                "value": item.get("ip") or item.get("host", ""),
                "ip": item.get("ip") or item.get("host", ""),
                "port": int(item["port"]),
                "protocol": str(item.get("protocol", "tcp")),
                "service": "",
                "version": "",
                "confidence": "HIGH",
            }
            for item in parsed
        ]

    def produce_findings(self, normalized: list[dict], engagement_id: str) -> list[Finding]:
        return [
            Finding(
                engagement_id=engagement_id,
                phase=self.phase,
                title=f"{item['value']}:{item['port']}/{item['protocol']}",
                severity="info",
                description=f"Open port {item['port']}/{item['protocol']}",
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
        pass


PluginRegistry.get_instance().register(
    "port_scan",
    NaabuAdapter,
    ToolMetadata(
        tool_id="naabu",
        binary_name="naabu",
        binary_version="",
        capabilities=["port_scan"],
        supported_phases=["scanning"],
        input_types=["ip", "domain"],
        output_schema="port_scan_result",
        requirements=[],
        estimated_runtime_s=180,
        risk_level="MEDIUM",
        required_privileges="none",
        priority=110,
    ),
)
