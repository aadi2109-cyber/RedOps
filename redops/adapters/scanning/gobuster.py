from __future__ import annotations

import re
import subprocess
from pathlib import Path
from uuid import uuid4

from redops.adapters.base import ToolAdapter
from redops.adapters.scanning.ffuf import _resolve_wordlist
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.models.finding import Finding

_HTTPS_PORTS = {443, 8443, 4443, 9443}

# "http://host/path (Status: 200) [Size: 1234]" or with a redirect:
# "... [Size: 0] [--> /other]"
_RESULT_LINE = re.compile(
    r"^(?P<url>\S+)\s+\(Status:\s*(?P<status>\d+)\)\s*\[Size:\s*(?P<length>\d+)\]"
)


class GobusterAdapter(ToolAdapter):
    """Alternate web content/path discovery tool, picked over ffuf with "use": "gobuster"."""

    name = "gobuster"
    phase = "scanning"
    timeout_seconds = 180

    def __init__(self) -> None:
        self._tool_version = ""
        self._raw_stdout = ""
        self._wordlist_path: Path | None = None

    def prepare(self) -> None:
        try:
            result = subprocess.run(["gobuster", "version"], capture_output=True, text=True, timeout=5)
            raw = (result.stdout or result.stderr).strip()
            self._tool_version = raw.splitlines()[0] if raw else "unknown"
        except FileNotFoundError:
            self._tool_version = "not_found"

    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        engagement_id = str(options.get("engagement_id", uuid4().hex[:8])).replace("/", "_").replace("\\", "_")
        wordlist_src, is_file = _resolve_wordlist(options.get("wordlist"))
        if is_file:
            wordlist_path = wordlist_src
        else:
            import tempfile
            self._wordlist_path = Path(tempfile.gettempdir()) / f"gobuster_wl_{engagement_id}.txt"
            self._wordlist_path.write_text(wordlist_src, encoding="utf-8")
            wordlist_path = str(self._wordlist_path)

        ports_raw = options.get("ports")
        ports = [int(p) for p in ports_raw] if ports_raw else [int(options.get("port", 80))]

        outputs: list[subprocess.CompletedProcess] = []
        for port in ports:
            self.check_cancelled()
            scheme = "https" if port in _HTTPS_PORTS else "http"
            url = f"{scheme}://{target}:{port}" if port not in (80, 443) else f"{scheme}://{target}"
            command = [
                "gobuster", "dir",
                "-u", url,
                "-w", wordlist_path,
                "-q", "--no-progress", "--no-error", "-e", "-nc",
                "-t", "20",
            ]
            outputs.append(self.run_command(command))
        combined = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout="\n".join(p.stdout or "" for p in outputs),
            stderr="\n".join(p.stderr or "" for p in outputs),
        )
        return combined

    def capture_stdout(self, proc: subprocess.CompletedProcess) -> str:
        self._raw_stdout = proc.stdout or ""
        return self._raw_stdout

    def capture_stderr(self, proc: subprocess.CompletedProcess) -> str:
        return proc.stderr or ""

    def parse(self, raw: str) -> list[dict]:
        results = []
        for line in raw.splitlines():
            m = _RESULT_LINE.match(line.strip())
            if m:
                results.append({
                    "url": m.group("url"),
                    "status": int(m.group("status")),
                    "length": int(m.group("length")),
                })
        return results

    def normalize(self, parsed: list[dict]) -> list[dict]:
        return [
            {
                "type": "web_path",
                "value": self._path_from_url(item["url"]),
                "url": item["url"],
                "status": item["status"],
                "length": item["length"],
                "confidence": "HIGH" if item["status"] in (200, 201, 204) else "MEDIUM",
            }
            for item in parsed
        ]

    def produce_findings(self, normalized: list[dict], engagement_id: str) -> list[Finding]:
        return [
            Finding(
                engagement_id=engagement_id,
                phase=self.phase,
                title=item["url"],
                severity="info",
                description=f"HTTP {item['status']} — {item['value']} ({item['length']} bytes)",
                evidence=item,
                type="web_path",
                producing_tool=self.name,
                tool_version=self._tool_version,
                producing_module="scanning",
                path=item["value"],
                raw_output_hash=self.hash_output(self._raw_stdout),
            )
            for item in normalized
        ]

    def cleanup(self) -> None:
        if self._wordlist_path:
            self._wordlist_path.unlink(missing_ok=True)
            self._wordlist_path = None

    @staticmethod
    def _path_from_url(url: str) -> str:
        remainder = url.split("://", 1)[-1]
        if "/" not in remainder:
            return "/"
        return "/" + remainder.split("/", 1)[1]


PluginRegistry.get_instance().register(
    "web_path_discovery",
    GobusterAdapter,
    ToolMetadata(
        tool_id="gobuster",
        binary_name="gobuster",
        binary_version="",
        capabilities=["web_path_discovery"],
        supported_phases=["scanning"],
        input_types=["port_map", "domain", "ip", "url"],
        output_schema="path_list",
        requirements=[],
        estimated_runtime_s=180,
        risk_level="MEDIUM",
        required_privileges="none",
        priority=110,
    ),
)
