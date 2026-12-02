from __future__ import annotations

import json
import subprocess
from urllib.parse import urlsplit

from redops.adapters.base import ToolAdapter
from redops.adapters.results import ErrorKind
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.core.traffic_analysis import analyze
from redops.core.traffic_sources import CaidoSource, TrafficSourceError, load_har
from redops.models.finding import Finding


def _target_host(target: str) -> str:
    host = urlsplit(target).hostname if "://" in target else target.split("/")[0].split(":")[0]
    return (host or "").lower()


class TrafficAnalyzerAdapter(ToolAdapter):
    """
    Passive analysis of HTTP traffic already captured by a proxy (Caido via
    ``caido-cli``, or any HAR export). Sends nothing to the target. Only
    exchanges for the task's target host and its subdomains are analyzed.
    The capture source is operator-configured (environment / ``har_path``
    inside the capture directory), never chosen by the LLM.
    """

    name = "traffic_analyzer"
    phase = "vuln_analysis"
    requires_network = False
    timeout_seconds = 120

    def __init__(self) -> None:
        self._tool_version = "builtin-1.0"
        self._results: list[dict] = []

    def prepare(self) -> None:
        pass

    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        host = _target_host(target)
        self._results = []
        try:
            har = options.get("har_path")
            if har:
                exchanges, source = load_har(har), "har"
            else:
                caido = CaidoSource.from_env()
                if caido is None:
                    raise TrafficSourceError(
                        "no capture configured: set har_path (inside the capture directory) "
                        "or REDOPS_CAIDO_URL and REDOPS_CAIDO_TOKEN")
                exchanges, source = caido.fetch(host), "caido"
        except TrafficSourceError as exc:
            self.report.record_failure(ErrorKind.PARSE, str(exc), host)
            return subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        self.check_cancelled()
        findings, summary = analyze(exchanges, host)
        for f in findings:
            f["capture_source"] = source
        self._results = findings
        self.report.record_ok()
        if not summary["analyzed"]:
            self.report.warn(
                f"traffic_analyzer: {len(exchanges)} captured exchange(s), none for {host}")
        return subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")

    def capture_stdout(self, proc: subprocess.CompletedProcess) -> str:
        return json.dumps(self._results)

    def capture_stderr(self, proc: subprocess.CompletedProcess) -> str:
        return ""

    def parse(self, raw: str) -> list[dict]:
        try:
            return json.loads(raw) if raw.strip() else []
        except json.JSONDecodeError:
            return []

    def normalize(self, parsed: list[dict]) -> list[dict]:
        return [{**item, "type": "web_vulnerability", "value": item["url"], "confidence": "MEDIUM"}
                for item in parsed]

    def produce_findings(self, normalized: list[dict], engagement_id: str) -> list[Finding]:
        return [
            Finding(
                engagement_id=engagement_id,
                phase=self.phase,
                title=f"[{item['owasp']}] {item['check'].replace('_', ' ').title()} — {item['url']}",
                severity=item["severity"],
                description=item["description"],
                evidence=item,
                type=item["type"],
                target=item["url"],
                cvss_score=item["cvss_score"],
                producing_tool=self.name,
                tool_version=self._tool_version,
                producing_module="vuln_analysis",
                raw_output_hash=self.hash_output(json.dumps(item, sort_keys=True)),
            )
            for item in normalized
        ]

    def cleanup(self) -> None:
        self._results = []


PluginRegistry.get_instance().register(
    "http_traffic_analysis",
    TrafficAnalyzerAdapter,
    ToolMetadata(
        tool_id="traffic_analyzer",
        binary_name="",
        binary_version="",
        capabilities=["http_traffic_analysis"],
        supported_phases=["vuln_analysis"],
        input_types=["capture"],
        output_schema="vulnerability_list",
        requirements=[],
        estimated_runtime_s=30,
        risk_level="LOW",
        required_privileges="none",
    ),
)
