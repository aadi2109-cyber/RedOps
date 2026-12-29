from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from uuid import uuid4

from redops.adapters.base import ToolAdapter
from redops.adapters.results import ErrorKind
from redops.adapters.scanning.nmap_xml import parse_nmap_xml
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.models.finding import Finding

# rustscan -g prints one "<host> -> [p1,p2,...]" line per host.
_GREPPABLE = re.compile(r"^\s*(?P<host>\S+)\s*->\s*\[(?P<ports>[^\]]*)\]\s*$")
_PORT_SPEC = re.compile(r"^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$")


class RustscanAdapter(ToolAdapter):
    """Fast TCP port discovery, the only port_scan tool. When the nmap binary is present
    it is run once, only on the ports rustscan found, to identify services, versions and
    CPEs (the usual rustscan -> nmap hand-off); without it findings carry no
    service/version/CPE, so CVE lookup has nothing to match."""

    name = "rustscan"
    phase = "scanning"
    timeout_seconds = 300

    def __init__(self) -> None:
        self._tool_version = ""
        self._raw_stdout = ""
        self._services: dict[tuple[str, int], tuple[str, list[str]]] = {}

    def prepare(self) -> None:
        try:
            result = subprocess.run(["rustscan", "--version"], capture_output=True, text=True, timeout=5)
            self._tool_version = (result.stdout or "").strip().split("\n")[0]
        except FileNotFoundError:
            self._tool_version = "not_found"

    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        ports = str(options.get("ports", "-")).strip()
        # -g: greppable, ports only (no nmap hand-off). --no-config: ignore a user
        # config that could add scripts or change the scan.
        command = ["rustscan", "--no-config", "-g", "-a", target]
        if ports not in ("", "-"):
            if not _PORT_SPEC.match(ports):
                raise ValueError(f"invalid port specification: {ports!r}")
            command += ["-p", ports] if "-" not in ports else ["-r", ports]
        proc = self.run_command(command)
        if proc.returncode == 0:
            self._identify_services(target, proc.stdout or "", options)
        return proc

    def _identify_services(self, target: str, stdout: str, options: dict) -> None:
        """Run nmap -sV on just the discovered ports; best effort, ports stay valid without it."""
        if not shutil.which("nmap"):
            return
        ports = sorted({p for h in self.parse(stdout) for p in h["open_ports"]})
        if not ports:
            return
        engagement_id = str(options.get("engagement_id", uuid4().hex[:8])).replace("/", "_").replace("\\", "_")
        out = Path(tempfile.gettempdir()) / f"rustscan_nmap_{engagement_id}_{uuid4().hex[:6]}.xml"
        try:
            self.run_command(
                ["nmap", "-sV", "-T4", "-p" + ",".join(map(str, ports)), "--open", "-oX", str(out), target]
            )
            if out.exists():
                try:
                    hosts = parse_nmap_xml(out.read_text(encoding="utf-8"))
                except ValueError:
                    return  # best effort: the open ports are still valid without service detail
                for host in hosts:
                    for port in host["open_ports"]:
                        label = " ".join(x for x in (port["service"], port["version"]) if x)
                        entry = (label, list(port["cpe"]))
                        self._services[(host["ip"], port["port"])] = entry
                        self._services.setdefault(("", port["port"]), entry)
        finally:
            out.unlink(missing_ok=True)

    def capture_stdout(self, proc: subprocess.CompletedProcess) -> str:
        self._raw_stdout = proc.stdout or ""
        return self._raw_stdout

    def capture_stderr(self, proc: subprocess.CompletedProcess) -> str:
        return proc.stderr or ""

    def parse(self, raw: str) -> list[dict]:
        results: list[dict] = []
        unparsed = 0
        for line in raw.splitlines():
            if not line.strip():
                continue
            match = _GREPPABLE.match(line)
            if not match:
                unparsed += 1
                continue
            ports = []
            for token in match.group("ports").split(","):
                token = token.strip()
                if token.isdigit() and 0 < int(token) < 65536:
                    ports.append(int(token))
            if ports:
                results.append({"host": match.group("host"), "open_ports": sorted(set(ports))})
        if raw.strip() and not results and unparsed:
            self.report.mark_output_unusable(ErrorKind.PARSE, "rustscan output could not be parsed")
        return results

    def normalize(self, parsed: list[dict]) -> list[dict]:
        normalized = []
        for host in parsed:
            for port in host["open_ports"]:
                name, version, cpe = self._service(host["host"], port)
                entry = {
                    "type": "open_port",
                    "value": host["host"],
                    "ip": host["host"],
                    "port": port,
                    "protocol": "tcp",
                    "service": name,
                    "version": version,
                    "confidence": "HIGH",
                }
                if cpe:
                    entry["cpe"] = cpe  # lets CVE correlation match the product, not words
                normalized.append(entry)
        return normalized

    def _service(self, host: str, port: int) -> tuple[str, str, list[str]]:
        label, cpe = self._services.get((host, port)) or self._services.get(("", port)) or ("", [])
        name, _, version = label.partition(" ")
        return name, version, cpe

    def produce_findings(self, normalized: list[dict], engagement_id: str) -> list[Finding]:
        return [
            Finding(
                engagement_id=engagement_id,
                phase=self.phase,
                title=f"{item['value']}:{item['port']}/{item['protocol']}",
                severity="info",
                description=f"Open port {item['port']}/{item['protocol']} {item['service']} {item['version']}".strip(),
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
    RustscanAdapter,
    ToolMetadata(
        tool_id="rustscan",
        binary_name="rustscan",
        binary_version="",
        capabilities=["port_scan"],
        supported_phases=["scanning"],
        input_types=["ip", "domain"],
        output_schema="port_scan_result",
        requirements=[],
        estimated_runtime_s=120,
        risk_level="MEDIUM",
        required_privileges="none",
            ),
)
