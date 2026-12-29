from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlparse
from uuid import uuid4

from redops.adapters.base import ToolAdapter
from redops.adapters.results import ErrorKind
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.models.finding import Finding

# Not every web server is on 80/443. Services nmap names something else (or nothing) still get
# probed when they were found open, so a database admin page on 8123 shows up as a web host.
_MAX_FIELD = 300


def _text(value, limit: int = _MAX_FIELD) -> str:
    return str(value or "").replace("\n", " ").replace("\r", " ").strip()[:limit]


class HttpxAdapter(ToolAdapter):
    """Which host:port pairs really speak HTTP, with status, title, server and technologies.

    Uses ProjectDiscovery's ``httpx`` (not the Python library of the same name). Redirects are
    followed only within the same host, so the probe never contacts a host scope did not clear."""

    name = "httpx"
    phase = "scanning"
    timeout_seconds = 180

    def __init__(self) -> None:
        self._input_path: Path | None = None
        self._tool_version = ""
        self._raw_stdout = ""
        self._target = ""

    def prepare(self) -> None:
        try:
            result = subprocess.run(["httpx", "-version"], capture_output=True, text=True, timeout=5)
            lines = [ln.strip() for ln in (result.stdout or result.stderr).splitlines() if ln.strip()]
            # httpx prints an ASCII-art banner first; the version is on the "Current Version" line.
            self._tool_version = next((ln for ln in lines if "version" in ln.lower()), lines[0] if lines else "")
        except FileNotFoundError:
            self._tool_version = "not_found"

    @staticmethod
    def _ports(options: dict) -> list[int]:
        raw = options.get("ports")
        if raw in (None, "", []):
            raw = [options.get("port", 80)]
        if isinstance(raw, (str, int)):
            raw = str(raw).split(",")
        ports = []
        for item in raw:
            text = str(item).strip()
            if text.isdigit() and 0 < int(text) < 65536 and int(text) not in ports:
                ports.append(int(text))
        return ports

    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        host = urlparse(target if "://" in target else f"//{target}").hostname or target
        self._target = host.lower()
        engagement_id = str(options.get("engagement_id", uuid4().hex[:8])).replace("/", "_").replace("\\", "_")
        self._input_path = Path(tempfile.gettempdir()) / f"httpx_{engagement_id}_{uuid4().hex[:8]}.txt"
        ports = self._ports(options)
        self._input_path.write_text("".join(f"{host}:{p}\n" for p in ports), encoding="utf-8")
        threads = str(min(int(getattr(getattr(self, "opsec_policy", None), "ffuf_threads", 25) or 25), 25))
        command = [
            "httpx", "-l", str(self._input_path), "-json", "-silent", "-no-color",
            "-status-code", "-title", "-tech-detect", "-web-server", "-content-type",
            "-follow-host-redirects", "-timeout", "10", "-retries", "1", "-threads", threads,
            "-duc",   # no update check: nothing but the target is contacted
        ]
        return self.run_command(command)

    def capture_stdout(self, proc: subprocess.CompletedProcess) -> str:
        self._raw_stdout = proc.stdout or ""
        return self._raw_stdout

    def capture_stderr(self, proc: subprocess.CompletedProcess) -> str:
        return proc.stderr or ""

    def parse(self, raw: str) -> list[dict]:
        results: list[dict] = []
        bad = 0
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                bad += 1
                continue
            if isinstance(item, dict) and not item.get("failed"):
                results.append(item)
        if bad:
            self.report.warn(f"httpx: {bad} output line(s) were not valid JSON and were skipped")
            if not results:
                self.report.mark_output_unusable(ErrorKind.PARSE, "httpx output contained no valid JSON")
        return results

    def normalize(self, parsed: list[dict]) -> list[dict]:
        normalized = []
        for item in parsed:
            url = _text(item.get("url"), 1000)
            parts = urlparse(url)
            host = (parts.hostname or "").lower()
            if not url or not host:
                continue
            if self._target and host != self._target:
                # A same-host redirect cannot change the host; anything else is not ours to report.
                self.report.warn(f"httpx: ignored a result for {host}, which was not the probed host")
                continue
            port = parts.port or (443 if parts.scheme == "https" else 80)
            tech = item.get("tech") or item.get("technologies") or []
            normalized.append({
                "type": "web_host",
                "value": host,
                "url": url,
                "scheme": parts.scheme,
                "port": port,
                "status_code": item.get("status_code") or item.get("status-code"),
                "title": _text(item.get("title")),
                "webserver": _text(item.get("webserver")),
                "content_type": _text(item.get("content_type") or item.get("content-type")),
                "tech": [_text(t, 80) for t in tech][:30] if isinstance(tech, list) else [],
                "redirect": _text(item.get("location"), 1000),
                "confidence": "HIGH",
            })
        return normalized

    def produce_findings(self, normalized: list[dict], engagement_id: str) -> list[Finding]:
        findings = []
        for item in normalized:
            bits = [str(item["status_code"] or "")]
            if item["title"]:
                bits.append(item["title"])
            findings.append(Finding(
                engagement_id=engagement_id,
                phase=self.phase,
                title=f"{item['url']} [{' '.join(b for b in bits if b)}]",
                severity="info",
                description=f"HTTP service answering at {item['url']}"
                            + (f" ({', '.join(item['tech'])})" if item["tech"] else ""),
                evidence=item,
                type=item["type"],
                target=item["value"],
                port=item["port"],
                producing_tool=self.name,
                tool_version=self._tool_version,
                producing_module="scanning",
                raw_output_hash=self.hash_output(self._raw_stdout),
            ))
        return findings

    def cleanup(self) -> None:
        if self._input_path:
            self._input_path.unlink(missing_ok=True)
            self._input_path = None


PluginRegistry.get_instance().register(
    "http_probe",
    HttpxAdapter,
    ToolMetadata(
        tool_id="httpx",
        binary_name="httpx",
        binary_version="",
        capabilities=["http_probe"],
        supported_phases=["scanning"],
        input_types=["port_map", "domain", "ip", "url"],
        output_schema="web_host_list",
        requirements=[],
        estimated_runtime_s=60,
        risk_level="LOW",
        required_privileges="none",
    ),
)
