from __future__ import annotations

import json
import logging
import subprocess
import tempfile
from pathlib import Path
from uuid import uuid4

from redops.adapters.base import ToolAdapter
from redops.adapters.results import ErrorKind
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.models.finding import Finding

logger = logging.getLogger(__name__)

# Option value meaning "use the adapter's built-in wordlist" (not a path).
BUILTIN_WORDLIST_SENTINEL = "builtin"

# Wordlist resolution order — first existing path wins
_WORDLIST_CANDIDATES = [
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/seclists/Discovery/Web-Content/raft-small-words.txt",
    "/snap/seclists/current/Discovery/Web-Content/common.txt",
    "/snap/seclists/current/Discovery/Web-Content/raft-small-words.txt",
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/dirb/wordlists/common.txt",
]

# Minimal built-in fallback — common paths that are genuinely interesting
_BUILTIN_WORDLIST = "\n".join([
    "admin", "login", "api", "api/v1", "api/v2", "dashboard", "upload",
    "config", "backup", "db", "database", ".env", ".git", "console",
    "phpmyadmin", "wp-admin", "wp-login.php", "robots.txt", "sitemap.xml",
    "swagger.json", "openapi.json", "graphql", "health", "status", "metrics",
    "actuator", "actuator/health", "actuator/env", "server-status",
    "index.php", "index.html", "info.php", "phpinfo.php",
    "static", "assets", "js", "css", "images", "files", "uploads",
    "user", "users", "account", "accounts", "profile", "register",
    "logout", "auth", "oauth", "token", "reset", "forgot-password",
    "search", "export", "import", "download", "report", "reports",
])


def _resolve_wordlist(custom: str | None = None) -> tuple[str, bool]:
    """
    Returns (wordlist_path_or_content, is_file).
    Prefers installed wordlist files; falls back to built-in content written to a tempfile.
    """
    if custom and custom != BUILTIN_WORDLIST_SENTINEL and Path(custom).is_file():
        return custom, True
    for candidate in _WORDLIST_CANDIDATES:
        if Path(candidate).is_file():
            return candidate, True
    logger.warning(
        "ffuf: no installed wordlist found in %s; falling back to the minimal "
        "built-in list (%d entries). Install seclists for better coverage.",
        _WORDLIST_CANDIDATES, len(_BUILTIN_WORDLIST.splitlines()),
    )
    return _BUILTIN_WORDLIST, False


class FfufAdapter(ToolAdapter):
    name = "ffuf"
    phase = "scanning"
    timeout_seconds = 180

    def __init__(self) -> None:
        self._output_path: Path | None = None
        self._extra_output_paths: list[Path] = []
        self._wordlist_path: Path | None = None   # temp file if built-in wordlist used
        self._tool_version = ""
        self._raw_stdout = ""
        self.opsec_policy = None

    def prepare(self) -> None:
        try:
            result = subprocess.run(["ffuf", "-V"], capture_output=True, text=True, timeout=5)
            self._tool_version = (result.stdout or result.stderr).strip().split("\n")[0]
        except FileNotFoundError:
            self._tool_version = "not_found"

    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        engagement_id = str(options.get("engagement_id", uuid4().hex[:8])).replace("/", "_").replace("\\", "_")
        safe = "".join(c if c.isalnum() or c in ".-" else "_" for c in target)
        self._output_path = Path(tempfile.gettempdir()) / f"ffuf_{engagement_id}_{safe}.json"

        # Resolve wordlist
        wordlist_src, is_file = _resolve_wordlist(options.get("wordlist"))
        if not is_file:
            self._wordlist_path = Path(tempfile.gettempdir()) / f"ffuf_wl_{engagement_id}.txt"
            self._wordlist_path.write_text(wordlist_src, encoding="utf-8")
            wordlist_path = str(self._wordlist_path)
        else:
            wordlist_path = wordlist_src

        # Opsec-aware thread count
        threads = str(getattr(self.opsec_policy, "ffuf_threads", 50) if self.opsec_policy else 50)

        _HTTPS_PORTS = {443, 8443, 4443, 9443}

        # Support single port or list of ports — run ffuf once per port
        ports_raw = options.get("ports", None)
        if ports_raw:
            ports = [int(p) for p in ports_raw]
        elif options.get("port") is not None:
            ports = [int(options["port"])]
        else:
            ports = [80]

        last_proc = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        for i, port in enumerate(ports):
            self.check_cancelled()
            scheme = "https" if port in _HTTPS_PORTS else "http"
            if port not in (80, 443):
                url = f"{scheme}://{target}:{port}/FUZZ"
            else:
                url = f"{scheme}://{target}/FUZZ"

            out_path = self._output_path.with_suffix(f".p{port}.json") if i > 0 else self._output_path
            command = [
                "ffuf",
                "-u", url,
                "-w", wordlist_path,
                "-mc", "200,201,204,301,302,307,401,403,405",
                "-o", str(out_path),
                "-of", "json",
                "-t", threads,
                "-timeout", "10",
                "-s",
            ]
            proc = self.run_command(command)
            last_proc = proc
            # Merge additional port output files into primary output path
            if i > 0 and out_path.exists():
                self._extra_output_paths.append(out_path)

        return last_proc

    def capture_stdout(self, proc: subprocess.CompletedProcess) -> str:
        # Merge primary output with any extra per-port output files
        all_results: list[dict] = []
        for path in [self._output_path] + self._extra_output_paths:
            if path and path.exists():
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                    all_results.extend(data.get("results", []))
                except (OSError, ValueError) as exc:
                    self.report.mark_output_unusable(
                        ErrorKind.PARSE, f"ffuf output file unreadable: {type(exc).__name__}", path.name,
                    )
        if all_results:
            self._raw_stdout = json.dumps({"results": all_results})
        else:
            self._raw_stdout = proc.stdout or ""
        return self._raw_stdout

    def capture_stderr(self, proc: subprocess.CompletedProcess) -> str:
        return proc.stderr or ""

    def parse(self, raw: str) -> list[dict]:
        if not raw.strip():
            return []
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            self.report.mark_output_unusable(ErrorKind.PARSE, f"ffuf JSON could not be parsed: {exc}")
            return []
        results = []
        for item in payload.get("results", []):
            url = str(item.get("url", ""))
            results.append({
                "url":    url,
                "path":   self._path_from_url(url),
                "status": int(item.get("status", 0)),
                "length": int(item.get("length", 0)),
                "words":  int(item.get("words", 0)),
                "lines":  int(item.get("lines", 0)),
            })
        return results

    def normalize(self, parsed: list[dict]) -> list[dict]:
        return [
            {
                "type":       "web_path",
                "value":      item["path"],
                "url":        item["url"],
                "status":     item["status"],
                "length":     item["length"],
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
        if self._output_path:
            self._output_path.unlink(missing_ok=True)
            self._output_path = None
        for p in self._extra_output_paths:
            p.unlink(missing_ok=True)
        self._extra_output_paths = []
        if self._wordlist_path:
            self._wordlist_path.unlink(missing_ok=True)
            self._wordlist_path = None

    def _path_from_url(self, url: str) -> str:
        remainder = url.split("://", 1)[-1]
        if "/" not in remainder:
            return "/"
        return "/" + remainder.split("/", 1)[1]


PluginRegistry.get_instance().register(
    "web_path_discovery",
    FfufAdapter,
    ToolMetadata(
        tool_id="ffuf",
        binary_name="ffuf",
        binary_version="",
        capabilities=["web_path_discovery"],
        supported_phases=["scanning"],
        input_types=["port_map", "domain", "ip", "url"],
        output_schema="path_list",
        requirements=[],
        estimated_runtime_s=180,
        risk_level="MEDIUM",
        required_privileges="none",
    ),
)
