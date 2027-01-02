from __future__ import annotations

import json
import subprocess
import urllib.parse
from html.parser import HTMLParser

from redops.adapters.base import EXPECTED_HTTP_ERRORS, ToolAdapter
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.models.finding import Finding


class _FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict] = []
        self._current_form: dict | None = None
        self._current_params: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = dict(attrs)
        if tag == "form":
            self._current_form = {
                "action": attr.get("action", ""),
                "method": (attr.get("method") or "GET").upper(),
            }
            self._current_params = []
        elif tag in ("input", "select", "textarea") and self._current_form is not None:
            name = attr.get("name")
            if name:
                self._current_params.append(name)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._current_form is not None:
            self._current_form["params"] = self._current_params
            self.forms.append(self._current_form)
            self._current_form = None
            self._current_params = []


class FormCrawlerAdapter(ToolAdapter):
    """
    Fetches each ffuf-discovered URL, parses HTML forms and query-string params.
    No external binary: HTTP goes through the engagement's ScopedHttpClient,
    parsing is html.parser.
    """

    name = "form_crawler"
    phase = "scanning"
    requires_network = True
    uses_http_client = True
    timeout_seconds = 60

    _COMMON_PARAM_PATHS = [
        "search", "login", "signin", "register", "contact",
        "index.php", "index.asp", "default.asp",
    ]

    def __init__(self) -> None:
        self._tool_version = "builtin-1.0"
        self._results: list[dict] = []
        self._base_url = ""

    def prepare(self) -> None:
        pass

    _HTTPS_PORTS = {443, 8443, 4443, 9443}

    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        # ``target`` can already carry its own port (e.g. "localhost:32768", a bare
        # host:port an operator typed rather than a URL). Strip it before appending
        # the scanned port below, or a non-standard-port target ends up built as
        # "http://localhost:32768:80/" — a double port that scope_aware_http's URL
        # parser rejects as malformed (matches httpx_probe's convention for the
        # same host-vs-target-string problem).
        host = urllib.parse.urlparse(target if "://" in target else f"//{target}").hostname or target

        ports_raw = options.get("ports", None)
        if ports_raw:
            ports = [int(p) for p in ports_raw]
        else:
            ports = [int(options.get("port", 80))]

        urls: list[str] = options.get("urls", [])

        self._results = []
        for port in ports:
            scheme = "https" if port in self._HTTPS_PORTS else "http"
            self._base_url = f"{scheme}://{host}:{port}"
            port_urls = [u for u in urls if self._url_matches_port(u, port)] or (
                [self._base_url + "/"] if not urls else []
            )
            for url in port_urls:
                self._probe_url(url)
            # Also probe root of each port even if no discovered paths for it
            root = self._base_url + "/"
            if root not in port_urls:
                self._probe_url(root)

        return subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")

    def _probe_url(self, url: str) -> None:
        self.check_cancelled()
        try:
            # Scope is re-checked for this URL and every redirect hop; an
            # out-of-scope URL raises DestinationRejected before anything is sent.
            resp = self.http_request(
                "GET", url,
                headers={"User-Agent": "redops-form-crawler/1.0"},
                timeout=8, follow_redirects=True, max_body_bytes=65536,
            )
        except EXPECTED_HTTP_ERRORS:
            return
        if not resp.ok or "html" not in resp.header("content-type").lower():
            return
        body = resp.text()

        # Parse forms
        parser = _FormParser()
        parser.feed(body)
        for form in parser.forms:
            action = form.get("action", "") or "/"
            if not action.startswith("http"):
                action = urllib.parse.urljoin(url, action)
            if form.get("params"):
                self._results.append({
                    "kind": "web_form",
                    "url": action,
                    "method": form["method"],
                    "params": form["params"],
                    "source_url": url,
                })

        # Extract query-string params from hrefs
        from html.parser import HTMLParser as _HP

        class _LinkParser(_HP):
            links: list[str] = []

            def handle_starttag(self, tag, attrs):
                if tag == "a":
                    href = dict(attrs).get("href", "")
                    if href and "?" in href:
                        self.links.append(href)

        lp = _LinkParser()
        lp.feed(body)
        seen_params: set[str] = set()
        for href in lp.links:
            full = urllib.parse.urljoin(url, href)
            parsed = urllib.parse.urlparse(full)
            params = list(urllib.parse.parse_qs(parsed.query).keys())
            key = f"{parsed.path}?{'&'.join(sorted(params))}"
            if params and key not in seen_params:
                seen_params.add(key)
                self._results.append({
                    "kind": "web_param",
                    "url": full,
                    "method": "GET",
                    "params": params,
                    "source_url": url,
                })

    @staticmethod
    def _url_matches_port(url: str, port: int) -> bool:
        parsed = urllib.parse.urlparse(url)
        if parsed.port:
            return parsed.port == port
        return (parsed.scheme == "http" and port == 80) or (parsed.scheme == "https" and port == 443)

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
        return [
            {
                "type": item["kind"],   # "web_form" or "web_param"
                "value": item["url"],
                "url": item["url"],
                "method": item["method"],
                "params": item["params"],
                "source_url": item.get("source_url", ""),
                "confidence": "HIGH",
            }
            for item in parsed
        ]

    def produce_findings(self, normalized: list[dict], engagement_id: str) -> list[Finding]:
        return [
            Finding(
                engagement_id=engagement_id,
                phase=self.phase,
                title=f"{item['method']} {item['url']} [{', '.join(item['params'])}]",
                severity="info",
                description=(
                    f"{'Form' if item['type'] == 'web_form' else 'Query params'} discovered: "
                    f"{item['method']} {item['url']} — params: {', '.join(item['params'])}"
                ),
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
        self._results = []


PluginRegistry.get_instance().register(
    "web_param_discovery",
    FormCrawlerAdapter,
    ToolMetadata(
        tool_id="form_crawler",
        binary_name="",
        binary_version="",
        capabilities=["web_param_discovery"],
        supported_phases=["scanning"],
        input_types=["url", "path_list"],
        output_schema="param_list",
        requirements=[],
        estimated_runtime_s=30,
        risk_level="LOW",
        required_privileges="none",
    ),
)
