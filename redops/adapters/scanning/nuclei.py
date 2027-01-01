from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path
from uuid import uuid4

from redops.adapters.base import ToolAdapter
from redops.adapters.results import ErrorKind
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.models.finding import Finding


class NucleiAdapter(ToolAdapter):
    name = "nuclei"
    phase = "vuln_analysis"
    timeout_seconds = 300
    _HTTPS_PORTS = {443, 8443, 4443, 9443}

    def __init__(self) -> None:
        self._output_path: Path | None = None
        self._tool_version = ""

    def prepare(self) -> None:
        try:
            result = subprocess.run(["nuclei", "-version"], capture_output=True, text=True, timeout=5)
            self._tool_version = (result.stdout or result.stderr).strip().split("\n")[0]
        except FileNotFoundError:
            self._tool_version = "not_found"
            return
        self._ensure_templates()

    @staticmethod
    def _ensure_templates() -> None:
        """`redops tools install` only pins and verifies the nuclei binary — the
        template set is a separate, unversioned git checkout nuclei itself manages
        (no fixed release/checksum to pin against, unlike the binary). Without it
        nuclei refuses to scan at all ("no templates provided for scan"). Best
        effort, one-time per process: never raises, and a failure here (e.g. no
        network to github.com) is left for the real scan attempt to report.
        """
        templates_dir = Path.home() / "nuclei-templates"
        if templates_dir.is_dir() and any(templates_dir.glob("**/*.yaml")):
            return
        try:
            subprocess.run(
                ["nuclei", "-update-templates"],
                capture_output=True, text=True, timeout=120,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            pass  # execute() will surface a clear failure if templates are still missing

    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        engagement_id = str(options.get("engagement_id", uuid4().hex[:8])).replace("/", "_").replace("\\", "_")
        safe = "".join(c if c.isalnum() or c in ".-" else "_" for c in target)
        self._output_path = Path(tempfile.gettempdir()) / f"nuclei_{engagement_id}_{safe}.jsonl"
        port = options.get("port")
        scheme = "https" if port in self._HTTPS_PORTS else "http"
        url = f"{scheme}://{target}:{port}" if port else f"http://{target}"
        severity = options.get("severity", "medium,high,critical")
        command = [
            "nuclei", "-u", url,
            "-severity", severity,
            "-jsonl-export", str(self._output_path),
            "-silent",
            "-no-interactsh",
        ]
        return self.run_command(command)

    def capture_stdout(self, proc: subprocess.CompletedProcess) -> str:
        if self._output_path and self._output_path.exists():
            return self._output_path.read_text(encoding="utf-8")
        return proc.stdout or ""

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
                parsed = json.loads(line)
            except json.JSONDecodeError:
                bad_lines += 1
                continue
            if isinstance(parsed, dict):
                results.append(parsed)
            else:
                bad_lines += 1
        if bad_lines:
            self.report.warn(f"nuclei: {bad_lines} output line(s) were not valid JSON and were skipped")
            if not results:
                self.report.mark_output_unusable(ErrorKind.PARSE, "nuclei output contained no valid JSON")
        return results

    def normalize(self, parsed: list[dict]) -> list[dict]:
        normalized = []
        for item in parsed:
            info = item.get("info", {})
            severity = info.get("severity", "unknown").lower()
            cvss = info.get("classification", {}).get("cvss-score", 0.0)
            normalized.append({
                "type": "vulnerability",
                "value": item.get("matched-at", item.get("host", "")),
                "template_id": item.get("template-id", ""),
                "name": info.get("name", ""),
                "severity": severity,
                "description": info.get("description", ""),
                "cvss_score": float(cvss) if cvss else 0.0,
                "tags": info.get("tags", []),
                "confidence": "HIGH",
                "raw": item,
            })
        return normalized

    def produce_findings(self, normalized: list[dict], engagement_id: str) -> list[Finding]:
        sev_map = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info"}
        return [
            Finding(
                engagement_id=engagement_id,
                phase=self.phase,
                title=f"{item['template_id']}: {item['name']}",
                severity=sev_map.get(item["severity"], "medium"),
                description=item["description"],
                evidence=item,
                type=item["type"],
                target=item["value"],
                cvss_score=item["cvss_score"],
                producing_tool=self.name,
                tool_version=self._tool_version,
                producing_module="vuln_analysis",
                raw_output_hash=self.hash_output(str(item.get("raw", ""))),
            )
            for item in normalized
        ]

    def cleanup(self) -> None:
        if self._output_path:
            self._output_path.unlink(missing_ok=True)
            self._output_path = None


PluginRegistry.get_instance().register(
    "vuln_scan",
    NucleiAdapter,
    ToolMetadata(
        tool_id="nuclei",
        binary_name="nuclei",
        binary_version="",
        capabilities=["vuln_scan"],
        supported_phases=["vuln_analysis"],
        input_types=["domain", "ip", "url"],
        output_schema="vulnerability_list",
        requirements=[],
        estimated_runtime_s=300,
        risk_level="MEDIUM",
        required_privileges="none",
    ),
)
