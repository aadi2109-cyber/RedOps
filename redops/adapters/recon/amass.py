from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path
from uuid import uuid4

from redops.adapters.base import ToolAdapter
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.models.finding import Finding


class AmassAdapter(ToolAdapter):
    name = "amass"
    phase = "recon"
    timeout_seconds = 180

    def __init__(self) -> None:
        self._output_path: Path | None = None
        self._tool_version = ""

    def prepare(self) -> None:
        try:
            result = subprocess.run(["amass", "-version"], capture_output=True, text=True, timeout=5)
            self._tool_version = (result.stdout or result.stderr).strip().split("\n")[0]
        except FileNotFoundError:
            self._tool_version = "not_found"

    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        engagement_id = str(options.get("engagement_id", uuid4().hex[:8])).replace("/", "_").replace("\\", "_")
        self._output_path = Path(tempfile.gettempdir()) / f"amass_{engagement_id}.txt"
        command = ["amass", "enum", "-passive", "-d", target, "-o", str(self._output_path)]
        return subprocess.run(command, capture_output=True, text=True, timeout=self.timeout_seconds, check=False)

    def capture_stdout(self, proc: subprocess.CompletedProcess) -> str:
        if self._output_path and self._output_path.exists():
            return self._output_path.read_text(encoding="utf-8")
        return proc.stdout or ""

    def capture_stderr(self, proc: subprocess.CompletedProcess) -> str:
        return proc.stderr or ""

    def parse(self, raw: str) -> list[dict]:
        return [
            {"subdomain": line.strip().lower()}
            for line in raw.splitlines()
            if line.strip() and not line.startswith("#")
        ]

    def normalize(self, parsed: list[dict]) -> list[dict]:
        return [{"type": "subdomain", "value": item["subdomain"], "confidence": "MEDIUM"} for item in parsed]

    def produce_findings(self, normalized: list[dict], engagement_id: str) -> list[Finding]:
        return [
            Finding(
                engagement_id=engagement_id,
                phase=self.phase,
                title=item["value"],
                severity="info",
                description=f"Subdomain discovered by {self.name}",
                evidence=item,
                type=item["type"],
                target=item["value"],
                producing_tool=self.name,
                tool_version=self._tool_version,
                producing_module="recon",
                raw_output_hash=self.hash_output(str(item)),
            )
            for item in normalized
        ]

    def cleanup(self) -> None:
        if self._output_path:
            self._output_path.unlink(missing_ok=True)
            self._output_path = None


PluginRegistry.get_instance().register(
    "subdomain_enum",
    AmassAdapter,
    ToolMetadata(
        tool_id="amass",
        binary_name="amass",
        binary_version="",
        capabilities=["subdomain_enum"],
        supported_phases=["recon"],
        input_types=["domain"],
        output_schema="subdomain_list",
        requirements=[],
        estimated_runtime_s=180,
        risk_level="LOW",
        required_privileges="none",
    ),
)
