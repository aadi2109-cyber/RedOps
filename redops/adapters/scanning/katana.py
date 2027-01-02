from __future__ import annotations

import json
import subprocess
import urllib.parse

from redops.adapters.base import ToolAdapter
from redops.adapters.results import ErrorKind
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.models.finding import Finding

_HTTPS_PORTS = {443, 8443, 4443, 9443}


class KatanaAdapter(ToolAdapter):
    """Alternate web crawler (ProjectDiscovery), picked over form_crawler with
    "use": "katana". Crawls JS/HTML and reports URLs with query-string params."""

    name = "katana"
    phase = "scanning"
    requires_network = True
    timeout_seconds = 120

    def __init__(self) -> None:
        self._tool_version = ""
        self._raw_stdout = ""

    def prepare(self) -> None:
        try:
            result = subprocess.run(["katana", "-version"], capture_output=True, text=True, timeout=5)
            raw = (result.stdout or result.stderr).strip()
            self._tool_version = raw.splitlines()[0] if raw else "unknown"
        except FileNotFoundError:
            self._tool_version = "not_found"

    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        # ``target`` can already carry its own port (e.g. "localhost:32768", a bare
        # host:port an operator typed rather than a URL). Strip it before appending
        # the scanned port below, or a non-standard-port target ends up built as
        # "http://localhost:32768:32768" — a double port that scope_aware_http's
        # URL parser rejects as malformed (matches httpx_probe's convention for
        # the same host-vs-target-string problem).
        host = urllib.parse.urlparse(target if "://" in target else f"//{target}").hostname or target

        ports_raw = options.get("ports")
        ports = [int(p) for p in ports_raw] if ports_raw else [int(options.get("port", 80))]
        urls: list[str] = options.get("urls") or []

        outputs: list[subprocess.CompletedProcess] = []
        for port in ports:
            self.check_cancelled()
            scheme = "https" if port in _HTTPS_PORTS else "http"
            base = f"{scheme}://{host}:{port}" if port not in (80, 443) else f"{scheme}://{host}"
            seeds = [u for u in urls if u.startswith(base)] or [base]
            command = [
                "katana", "-silent", "-jsonl", "-omit-raw", "-depth", "2", "-no-color",
            ]
            for seed in seeds:
                command += ["-u", seed]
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
            if isinstance(item, dict) and item.get("request", {}).get("endpoint"):
                results.append(item)
            else:
                bad_lines += 1
        if bad_lines and not results:
            self.report.mark_output_unusable(ErrorKind.PARSE, "katana output contained no valid JSON")
        return results

    def normalize(self, parsed: list[dict]) -> list[dict]:
        normalized = []
        seen = set()
        for item in parsed:
            url = str(item["request"]["endpoint"])
            params = list(urllib.parse.parse_qs(urllib.parse.urlparse(url).query).keys())
            if not params or url in seen:
                continue
            seen.add(url)
            status = (item.get("response") or {}).get("status_code", 0)
            normalized.append({
                "type": "web_param",
                "value": url,
                "url": url,
                "method": item["request"].get("method", "GET"),
                "params": params,
                "source_url": item["request"].get("source", ""),
                "confidence": "HIGH" if status else "MEDIUM",
            })
        return normalized

    def produce_findings(self, normalized: list[dict], engagement_id: str) -> list[Finding]:
        return [
            Finding(
                engagement_id=engagement_id,
                phase=self.phase,
                title=f"{item['method']} {item['url']} [{', '.join(item['params'])}]",
                severity="info",
                description=f"Query params discovered: {item['method']} {item['url']} — params: {', '.join(item['params'])}",
                evidence=item,
                type=item["type"],
                target=item["url"],
                producing_tool=self.name,
                tool_version=self._tool_version,
                producing_module="scanning",
                raw_output_hash=self.hash_output(str(item)),
            )
            for item in normalized
        ]

    def cleanup(self) -> None:
        pass


PluginRegistry.get_instance().register(
    "web_param_discovery",
    KatanaAdapter,
    ToolMetadata(
        tool_id="katana",
        binary_name="katana",
        binary_version="",
        capabilities=["web_param_discovery"],
        supported_phases=["scanning"],
        input_types=["url", "path_list"],
        output_schema="param_list",
        requirements=[],
        estimated_runtime_s=120,
        risk_level="LOW",
        required_privileges="none",
        priority=110,
    ),
)
