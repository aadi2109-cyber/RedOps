"""Offline fixtures for end-to-end tests: a local HTTP site, fake adapters, a scripted LLM.

Nothing here touches the network beyond 127.0.0.1 or uses real customer-like data. The
real runtime, engine, policy, scope-aware HTTP client, evidence store and report builder
run unchanged; only the things that need binaries or a hosted LLM are replaced.
"""
from __future__ import annotations

import contextlib
import json
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from redops.adapters.base import ToolAdapter
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.models.finding import Finding


class FixtureSite:
    """A tiny synthetic web app on an ephemeral 127.0.0.1 port that records every request."""

    PAGE = b"<html><body><form action='/search' method='get'><input name='q'></form></body></html>"

    def __init__(self) -> None:
        self.requests: list[tuple[str, str]] = []
        site = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                site.requests.append((self.headers.get("Host", ""), self.path))
                body = site.PAGE if self.path.split("?")[0] in ("/", "/search") else b"not found"
                self.send_response(200 if body is site.PAGE else 404)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "FixtureSite":
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._server.shutdown()
        self._server.server_close()


class _FakeScanAdapter(ToolAdapter):
    """Stands in for a binary tool: one real, scope-checked request, one synthetic finding."""

    requires_network = True
    uses_http_client = True
    timeout_seconds = 10
    finding_type = ""
    capability = ""

    def prepare(self): pass
    def capture_stdout(self, proc): return ""
    def capture_stderr(self, proc): return ""
    def parse(self, raw): return self._items
    def normalize(self, parsed): return parsed
    def cleanup(self): pass

    def execute(self, target, options):
        ports = options.get("ports") or [options.get("port", 80)]
        port = int(ports[0] if isinstance(ports, list) else ports)
        resp = self.http_request("GET", f"http://{target}:{port}/")
        self._items = [{"target": target, "port": port, "status": resp.status}]
        return subprocess.CompletedProcess([], 0, "", "")


class FakePortScan(_FakeScanAdapter):
    name = "fixture_ports"
    phase = "scanning"

    def produce_findings(self, normalized, engagement_id):
        return [Finding(engagement_id=engagement_id, phase=self.phase, title=f"{i['target']}:{i['port']}/tcp (http)",
                        severity="info", description=f"Open port {i['port']} - http", evidence=i, type="open_port",
                        target=i["target"], producing_tool=self.name, tool_version="fixture", producing_module="scanning",
                        port=i["port"]) for i in normalized]


class FakeHttpProbe(_FakeScanAdapter):
    name = "fixture_probe"
    phase = "scanning"

    def produce_findings(self, normalized, engagement_id):
        return [Finding(engagement_id=engagement_id, phase=self.phase, title=f"http://{i['target']}:{i['port']}/ [200]",
                        severity="info", description="HTTP service", evidence={**i, "url": f"http://{i['target']}:{i['port']}/"},
                        type="web_host", target=i["target"], producing_tool=self.name, tool_version="fixture",
                        producing_module="scanning", port=i["port"]) for i in normalized]


class FakePathDiscovery(_FakeScanAdapter):
    name = "fixture_paths"
    phase = "scanning"

    def produce_findings(self, normalized, engagement_id):
        return [Finding(engagement_id=engagement_id, phase=self.phase, title=f"http://{i['target']}:{i['port']}/",
                        severity="info", description="HTTP 200 - /", evidence=i, type="web_path",
                        producing_tool=self.name, tool_version="fixture", producing_module="scanning", path="/")
                for i in normalized]


def _meta(tool_id: str, capability: str, phase: str) -> ToolMetadata:
    return ToolMetadata(tool_id=tool_id, binary_name="", binary_version="", capabilities=[capability],
                        supported_phases=[phase], input_types=["domain", "ip", "url"], output_schema="findings",
                        requirements=[], estimated_runtime_s=1, risk_level="LOW", required_privileges="none")


class ScriptedLLM:
    """Stands in for the cloud model: replies from a fixed script, cycling, and counts calls."""

    def __init__(self, port: int) -> None:
        opts = {"ports": [port]}
        self.script = [{"tool": "port_scan", "options": opts}, {"tool": "web_path_discovery", "options": opts},
                       {"tool": "web_param_discovery", "options": opts}, {"tool": "web_vuln_scan", "options": opts},
                       {"done": True, "summary": "fixture run finished"}]
        self.calls = 0

    def complete(self, prompt, model, options=None):
        choice = self.script[self.calls % len(self.script)]
        self.calls += 1
        return SimpleNamespace(text=json.dumps(choice), input_tokens=10, output_tokens=10,
                               prompt_tokens=10, completion_tokens=10, usage=None)


FIXTURE_HAR = "fixture.har"


def write_fixture_har(capture_dir: Path, port: int) -> Path:
    """A HAR as a proxy would have captured it from the fixture site (no security headers,
    a version-disclosing Server header)."""
    capture_dir.mkdir(parents=True, exist_ok=True)
    entry = {"request": {"method": "GET", "url": f"http://127.0.0.1:{port}/", "headers": []},
             "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "text/html"},
                                                     {"name": "Server", "value": "nginx/1.18.0"}],
                          "content": {"text": FixtureSite.PAGE.decode()}}}
    path = capture_dir / FIXTURE_HAR
    path.write_text(json.dumps({"log": {"entries": [entry]}}))
    return path


def import_fixture_har(event, orchestrator) -> None:
    """Question handler for tests: the operator imports the fixture HAR."""
    orchestrator.answer_question(event.payload["question_id"], "import_har", FIXTURE_HAR, actor="e2e-operator")


@contextlib.contextmanager
def offline_runtime(workdir: Path, port: int):
    """Run the real runtime in ``workdir`` with only fixture adapters and a scripted LLM.

    Restores the plugin registry, environment, cwd and settings cache on exit.
    """
    import redops.adapters.registry  # noqa: F401  (registers the real adapters once)
    from redops.config import get_settings
    from redops.core.llm_router import LLMRouter
    from redops.core.tool_discovery import KNOWN_TOOLS, ToolDiscovery, ToolPresence

    registry = PluginRegistry.get_instance()
    saved = (dict(registry._registry), dict(registry._by_tool_id))
    keep = {"form_crawler", "owasp_checker", "traffic_analyzer", "asset_analyzer"}
    registry._registry = {cap: [(c, m) for c, m in entries if m.tool_id in keep]
                          for cap, entries in saved[0].items()}
    registry._registry = {cap: e for cap, e in registry._registry.items() if e}
    registry._by_tool_id = {t: m for t, m in saved[1].items() if t in keep}
    registry.register("port_scan", FakePortScan, _meta("fixture_ports", "port_scan", "scanning"))
    registry.register("http_probe", FakeHttpProbe, _meta("fixture_probe", "http_probe", "scanning"))
    registry.register("web_path_discovery", FakePathDiscovery, _meta("fixture_paths", "web_path_discovery", "scanning"))

    def scan(self):
        return {t: ToolPresence(t, "", t in keep, None) for t in KNOWN_TOOLS}

    llm = ScriptedLLM(port)
    env_keys = ("REDOPS_DATABASE_PATH", "REDOPS_OPERATOR_LOG_PATH", "REDOPS_CAPTURE_DIR",
                "REDOPS_CAIDO_URL", "REDOPS_CAIDO_TOKEN", "REDOPS_CAPTURE_SILENCE_THRESHOLD_S")
    old_env = {k: os.environ.get(k) for k in env_keys}
    old_cwd = os.getcwd()
    os.environ["REDOPS_DATABASE_PATH"] = str(workdir / "engagement.sqlite3")
    os.environ["REDOPS_OPERATOR_LOG_PATH"] = str(workdir / "operator.log.jsonl")
    # The traffic analyzer: no Caido, and a HAR "captured" from the fixture site that the
    # operator can import when asked (see FIXTURE_HAR).
    for k in ("REDOPS_CAIDO_URL", "REDOPS_CAIDO_TOKEN"):
        os.environ.pop(k, None)
    os.environ["REDOPS_CAPTURE_DIR"] = str(workdir / "captures")
    os.environ["REDOPS_CAPTURE_SILENCE_THRESHOLD_S"] = "0"
    write_fixture_har(workdir / "captures", port)
    os.chdir(workdir)
    get_settings.cache_clear()
    try:
        with mock.patch.object(ToolDiscovery, "scan", scan), \
                mock.patch.object(LLMRouter, "_build_provider", lambda self, route: (llm, False)):
            yield llm
    finally:
        os.chdir(old_cwd)
        for k, v in old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        get_settings.cache_clear()
        registry._registry, registry._by_tool_id = saved
