from __future__ import annotations

import json
import subprocess
import urllib.parse

from redops.adapters.base import ToolAdapter
from redops.adapters.results import ErrorKind
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.models.finding import Finding


class GauAdapter(ToolAdapter):
    """Alternate web path source: passive historical URLs (Wayback/CommonCrawl/OTX/
    urlscan), no requests sent to the target. Picked over ffuf with "use": "gau"."""

    name = "gau"
    phase = "scanning"
    requires_network = True
    timeout_seconds = 120

    def __init__(self) -> None:
        self._tool_version = ""
        self._raw_stdout = ""

    def prepare(self) -> None:
        try:
            result = subprocess.run(["gau", "--version"], capture_output=True, text=True, timeout=5)
            raw = (result.stdout or result.stderr).strip()
            self._tool_version = raw.splitlines()[0] if raw else "unknown"
        except FileNotFoundError:
            self._tool_version = "not_found"

    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        host = target.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        command = ["gau", "--json", "--subs", host]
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
            if isinstance(item, dict) and item.get("url"):
                results.append(item)
            else:
                bad_lines += 1
        if bad_lines and not results:
            self.report.mark_output_unusable(ErrorKind.PARSE, "gau output contained no valid JSON")
        return results

    def normalize(self, parsed: list[dict]) -> list[dict]:
        normalized = []
        seen = set()
        for item in parsed:
            url = str(item["url"])
            parsed_url = urllib.parse.urlparse(url)
            path = parsed_url.path or "/"
            if url in seen:
                continue
            seen.add(url)
            normalized.append({
                "type": "web_path",
                "value": path,
                "url": url,
                "status": 0,
                "length": 0,
                "confidence": "MEDIUM",
            })
        return normalized

    def produce_findings(self, normalized: list[dict], engagement_id: str) -> list[Finding]:
        return [
            Finding(
                engagement_id=engagement_id,
                phase=self.phase,
                title=item["url"],
                severity="info",
                description=f"Historically archived URL — {item['value']}",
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
        pass


PluginRegistry.get_instance().register(
    "web_path_discovery",
    GauAdapter,
    ToolMetadata(
        tool_id="gau",
        binary_name="gau",
        binary_version="",
        capabilities=["web_path_discovery"],
        supported_phases=["scanning"],
        input_types=["port_map", "domain", "ip", "url"],
        output_schema="path_list",
        requirements=[],
        estimated_runtime_s=120,
        risk_level="LOW",
        required_privileges="none",
        priority=120,
    ),
)
