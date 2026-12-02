from __future__ import annotations

import json
import subprocess
import time
from urllib.parse import urlsplit

from redops.adapters.base import ToolAdapter
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.core.operator_input import NO_TRAFFIC_FOR_TARGET, NOT_CONFIGURED, SOURCE_ERROR, CaptureSilent
from redops.core.traffic_analysis import analyze, host_in_target
from redops.core.traffic_sources import CaidoSource, TrafficSourceError, load_har
from redops.models.finding import Finding


def _target_host(target: str) -> str:
    host = urlsplit(target).hostname if "://" in target else target.split("/")[0].split(":")[0]
    return (host or "").lower()


def _has_target_traffic(exchanges, host: str) -> bool:
    return any(host_in_target(ex.host, host) for ex in exchanges)


class TrafficAnalyzerAdapter(ToolAdapter):
    """
    Passive analysis of HTTP traffic already captured by a proxy (Caido via
    ``caido-cli``, or any HAR export). Sends nothing to the target. Only
    exchanges for the task's target host and its subdomains are analyzed.
    The capture source is operator-configured (environment / ``har_path``
    inside the capture directory), never chosen by the LLM.

    When there is nothing to analyze it raises ``CaptureSilent`` and the engine
    asks the operator: wait, import a HAR file, skip, or abort.
    """

    name = "traffic_analyzer"
    phase = "vuln_analysis"
    requires_network = False
    timeout_seconds = 120

    def __init__(self, silence_threshold_s: float | None = None,
                 poll_interval_s: float | None = None) -> None:
        self._tool_version = "builtin-1.1"
        self._results: list[dict] = []
        if silence_threshold_s is None or poll_interval_s is None:
            from redops.config import get_settings
            settings = get_settings()
            if silence_threshold_s is None:
                silence_threshold_s = settings.capture_silence_threshold_s
            if poll_interval_s is None:
                poll_interval_s = settings.capture_poll_interval_s
        self.silence_threshold_s = max(0.0, float(silence_threshold_s))
        self.poll_interval_s = max(0.1, float(poll_interval_s))
        # The adapter may poll the proxy for the whole silence window before it gives up,
        # so its time budget covers that window plus the analysis itself.
        self.timeout_seconds = int(self.silence_threshold_s) + 120

    def prepare(self) -> None:
        pass

    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        """Read the capture and analyze it. Raises ``CaptureSilent`` (the engine then asks
        the operator) when no capture is configured, the capture cannot be read, or it has
        no request for the target. Never records a quiet failure for those cases."""
        host = _target_host(target)
        self._results = []
        har = options.get("har_path")
        if har:
            source = "har"
            try:
                exchanges = load_har(har)
            except TrafficSourceError as exc:
                raise CaptureSilent(SOURCE_ERROR, f"could not read the HAR file: {exc}", source=source) from None
            if not _has_target_traffic(exchanges, host):
                raise CaptureSilent(
                    NO_TRAFFIC_FOR_TARGET,
                    f"the HAR file has {len(exchanges)} request(s), none for {host}", source=source)
        else:
            source = "caido"
            try:
                caido = CaidoSource.from_env()
            except TrafficSourceError as exc:
                raise CaptureSilent(SOURCE_ERROR, str(exc), source=source) from None
            if caido is None:
                raise CaptureSilent(
                    NOT_CONFIGURED,
                    "no capture is configured: set REDOPS_CAIDO_URL and REDOPS_CAIDO_TOKEN for a "
                    "running Caido, or import a HAR file from the capture directory")
            exchanges = self._poll_caido(caido, host)
        self.check_cancelled()
        findings, _summary = analyze(exchanges, host)
        for f in findings:
            f["capture_source"] = source
        self._results = findings
        self.report.record_ok()
        return subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")

    def _poll_caido(self, caido: CaidoSource, host: str) -> list:
        """Poll Caido (on loopback, never the target) until it holds a request for the
        target or the silence threshold passes."""
        started = time.monotonic()
        while True:
            self.check_cancelled()
            try:
                exchanges = caido.fetch(host)
            except TrafficSourceError as exc:
                raise CaptureSilent(SOURCE_ERROR, f"could not read from Caido: {exc}", source="caido") from None
            if _has_target_traffic(exchanges, host):
                return exchanges
            waited = time.monotonic() - started
            remaining = self.silence_threshold_s - waited
            if remaining <= 0:
                raise CaptureSilent(
                    NO_TRAFFIC_FOR_TARGET,
                    f"Caido has no request for {host} after {self.silence_threshold_s:.0f}s "
                    "(browse the target through the Caido proxy, or import a HAR file)",
                    silence_s=waited, source="caido")
            self._sleep(min(self.poll_interval_s, remaining))

    def _sleep(self, seconds: float) -> None:
        if self.cancel_token is not None:
            self.cancel_token.wait(seconds)
            self.cancel_token.raise_if_stopped()
        else:
            time.sleep(seconds)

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
