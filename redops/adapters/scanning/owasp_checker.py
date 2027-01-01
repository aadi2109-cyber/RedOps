from __future__ import annotations

import json
import subprocess
import urllib.parse

from redops.adapters.base import EXPECTED_HTTP_ERRORS, ToolAdapter
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.models.finding import Finding

# DB error substrings indicating SQLi. Each marker here must be specific to a
# database engine's own error text — a bare "syntax error" (or similar) also
# appears in shell, JSON and regex error messages that have nothing to do with
# SQL, so a payload like `'` that breaks a shell command (e.g. an OS command
# injection sink) would otherwise get mislabeled as confirmed SQLi.
_SQL_ERRORS = (
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "pg_query()",
    "sqlite3.operationalerror",
    "ora-00933",
    "microsoft ole db provider for sql server",
    "odbc sql server driver",
    "sql syntax",
)

_SENSITIVE_PATHS = [
    "/.env", "/.git/HEAD", "/phpinfo.php", "/backup.zip",
    "/config.php", "/wp-config.php", "/admin", "/phpmyadmin",
    "/.htaccess", "/robots.txt", "/sitemap.xml",
]

_SECURITY_HEADERS = {
    "X-Frame-Options": ("A05", "Clickjacking risk — X-Frame-Options header missing", "medium", 6.1),
    "X-Content-Type-Options": ("A05", "MIME sniffing risk — X-Content-Type-Options header missing", "low", 4.3),
    "Content-Security-Policy": ("A05", "XSS risk — Content-Security-Policy header missing", "medium", 6.1),
    "Strict-Transport-Security": ("A05", "Downgrade risk — HSTS header missing", "medium", 5.3),
    "Referrer-Policy": ("A05", "Info leak — Referrer-Policy header missing", "low", 3.1),
}


class _HttpStatusError(Exception):
    """A response with status >= 400: received fine, but carries no finding signal."""

    def __init__(self, status: int) -> None:
        super().__init__(f"HTTP {status}")
        self.status = status


# Failures already recorded in the run report by ToolAdapter.http_request.
# Cancellation/timeout and genuine bugs are deliberately not listed, so they
# propagate to ExecutionEngine.
_EXPECTED = (*EXPECTED_HTTP_ERRORS, _HttpStatusError)


class OwaspCheckerAdapter(ToolAdapter):
    """
    Active OWASP Top 10 probe runner. Sends harmless detection payloads
    to discover injection, header, and config vulnerabilities.
    No binary required: every request goes through the engagement's
    ScopedHttpClient, which re-checks scope per request and per redirect.
    """

    name = "owasp_checker"
    phase = "vuln_analysis"
    requires_network = True
    uses_http_client = True
    timeout_seconds = 120

    def __init__(self) -> None:
        self._tool_version = "builtin-1.0"
        self._vulns: list[dict] = []
        self._base_url = ""

    def prepare(self) -> None:
        pass

    _HTTPS_PORTS = {443, 8443, 4443, 9443}

    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        # Support single port or list of ports
        ports_raw = options.get("ports", None)
        if ports_raw:
            ports = [int(p) for p in ports_raw]
        else:
            ports = [int(options.get("port", 80))]

        targets: list[dict] = options.get("targets", [])
        self._vulns = []

        for port in ports:
            self.check_cancelled()
            scheme = "https" if port in self._HTTPS_PORTS else "http"
            self._base_url = f"{scheme}://{target}:{port}"

            # 1. Header checks on root
            self._check_headers(self._base_url + "/")

            # 2. Sensitive path exposure
            self._check_sensitive_paths()

            # 3. Per-parameter active probes (only for targets on this port)
            port_targets = [
                t for t in targets
                if self._url_port(t.get("url", ""), port)
            ] or targets  # fallback: run all targets on first port if no URL-port info
            for t in port_targets:
                url = t.get("url", "")
                params = t.get("params", [])
                method = t.get("method", "GET")
                if url and params:
                    self._check_sqli(url, params, method)
                    self._check_xss(url, params, method)
                    self._check_open_redirect(url, params, method)

            # 4. CORS misconfiguration on root
            self._check_cors(self._base_url + "/")

            # 5. Dangerous HTTP methods
            self._check_http_methods(self._base_url + "/")

        return subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")

    @staticmethod
    def _url_port(url: str, port: int) -> bool:
        """True if URL targets this port (or URL has no explicit port and port is 80/443)."""
        if not url:
            return False
        parsed = urllib.parse.urlparse(url)
        if parsed.port:
            return parsed.port == port
        # No explicit port in URL — matches default port for scheme
        return (parsed.scheme == "http" and port == 80) or (parsed.scheme == "https" and port == 443)

    # ── individual checks ────────────────────────────────────────────────────

    def _check_headers(self, url: str) -> None:
        try:
            resp = self._fetch(url, timeout=8)
        except _EXPECTED:
            return
        headers = resp.headers

        for header, (owasp, desc, severity, cvss) in _SECURITY_HEADERS.items():
            if header.lower() not in headers:
                self._vulns.append({
                    "check": f"missing_header_{header.lower().replace('-','_')}",
                    "owasp": owasp,
                    "url": url,
                    "severity": severity,
                    "cvss_score": cvss,
                    "description": desc,
                    "evidence": f"Header '{header}' absent in response",
                })

        # Server header disclosure
        server = headers.get("server", "")
        if server:
            self._vulns.append({
                "check": "server_version_disclosure",
                "owasp": "A05",
                "url": url,
                "severity": "low",
                "cvss_score": 3.1,
                "description": f"Server version disclosed: {server}",
                "evidence": f"Server: {server}",
            })

    def _check_sensitive_paths(self) -> None:
        for path in _SENSITIVE_PATHS:
            url = self._base_url + path
            try:
                resp = self._fetch(url, timeout=5, max_body_bytes=256)
                if resp.status == 200:
                    body_snippet = resp.text()
                    # Confirm it's not a generic 200 error page
                    if path == "/.git/HEAD" and "ref:" not in body_snippet:
                        continue
                    self._vulns.append({
                        "check": "sensitive_path_exposed",
                        "owasp": "A05",
                        "url": url,
                        "severity": "high" if path in ("/.env", "/.git/HEAD", "/wp-config.php") else "medium",
                        "cvss_score": 7.5 if path in ("/.env", "/.git/HEAD") else 5.3,
                        "description": f"Sensitive path accessible: {path}",
                        "evidence": f"HTTP 200 on {url}",
                    })
            except _EXPECTED:
                continue

    def _check_sqli(self, url: str, params: list[str], method: str) -> None:
        payloads = ["'", "' OR '1'='1", "1 AND 1=1--"]
        for param in params:
            for payload in payloads:
                try:
                    body, resp_url = self._send_probe(url, {param: payload}, method)
                    if any(e in body.lower() for e in _SQL_ERRORS):
                        self._vulns.append({
                            "check": "sqli_error_based",
                            "owasp": "A03",
                            "url": resp_url or url,
                            "param": param,
                            "payload": payload,
                            "severity": "high",
                            "cvss_score": 8.8,
                            "description": f"SQL injection error detected on parameter '{param}'",
                            "evidence": f"DB error in response to payload: {payload!r}",
                        })
                        return  # one hit per param is enough
                except _EXPECTED:
                    continue

    def _check_xss(self, url: str, params: list[str], method: str) -> None:
        payload = "<script>alert(1)</script>"
        for param in params:
            try:
                body, resp_url = self._send_probe(url, {param: payload}, method)
                if payload in body:
                    self._vulns.append({
                        "check": "xss_reflected",
                        "owasp": "A03",
                        "url": resp_url or url,
                        "param": param,
                        "payload": payload,
                        "severity": "medium",
                        "cvss_score": 6.1,
                        "description": f"Reflected XSS on parameter '{param}'",
                        "evidence": f"Payload reflected unescaped in response",
                    })
            except _EXPECTED:
                continue

    def _check_open_redirect(self, url: str, params: list[str], method: str) -> None:
        redirect_params = {"next", "redirect", "url", "return", "returnurl", "goto", "dest", "destination"}
        payload = "http://evil.redops.test"
        for param in params:
            if param.lower() not in redirect_params:
                continue
            try:
                # Don't follow the redirect (its target is deliberately out of
                # scope); just read where the server tries to send us.
                resp = self._send(url, {param: payload}, method, timeout=5, follow_redirects=False)
                location = resp.header("location")
                if "evil.redops.test" in location:
                    self._vulns.append({
                        "check": "open_redirect",
                        "owasp": "A01",
                        "url": url,
                        "param": param,
                        "severity": "medium",
                        "cvss_score": 6.1,
                        "description": f"Open redirect on parameter '{param}'",
                        "evidence": f"Location: {location}",
                    })
            except _EXPECTED:
                continue

    def _check_cors(self, url: str) -> None:
        try:
            resp = self._fetch(url, timeout=5, headers={"Origin": "https://evil.redops.test"})
            acao = resp.header("access-control-allow-origin")
            acac = resp.header("access-control-allow-credentials")
            if acao == "*" or "evil.redops.test" in acao:
                self._vulns.append({
                    "check": "cors_misconfiguration",
                    "owasp": "A01",
                    "url": url,
                    "severity": "medium" if acao == "*" else "high",
                    "cvss_score": 7.4 if acac.lower() == "true" else 5.3,
                    "description": f"CORS misconfiguration: Access-Control-Allow-Origin: {acao}",
                    "evidence": f"ACAO: {acao}, ACAC: {acac}",
                })
        except _EXPECTED:
            pass

    def _check_http_methods(self, url: str) -> None:
        try:
            resp = self._fetch(url, timeout=5, method="OPTIONS")
            allow = resp.header("allow")
            dangerous = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT") if m in allow]
            if dangerous:
                self._vulns.append({
                    "check": "dangerous_http_methods",
                    "owasp": "A05",
                    "url": url,
                    "severity": "medium",
                    "cvss_score": 5.3,
                    "description": f"Dangerous HTTP methods enabled: {', '.join(dangerous)}",
                    "evidence": f"Allow: {allow}",
                })
        except _EXPECTED:
            pass

    # ── helpers ──────────────────────────────────────────────────────────────

    def _fetch(self, url: str, *, timeout: float, method: str = "GET", headers: dict | None = None,
               max_body_bytes: int = 32768):
        """Send a scope-checked request, following in-scope redirects.

        Raises on 4xx/5xx like urllib.urlopen did, so callers keep treating
        error pages as "no signal".
        """
        resp = self.http_request(
            method, url, headers=headers, timeout=timeout,
            follow_redirects=True, max_body_bytes=max_body_bytes,
        )
        if resp.status >= 400:
            raise _HttpStatusError(resp.status)
        return resp

    def _send(self, url: str, params: dict, method: str, *, timeout: float, follow_redirects: bool):
        if method == "POST":
            return self.http_request(
                "POST", url, body=urllib.parse.urlencode(params).encode(),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=timeout, follow_redirects=follow_redirects, max_body_bytes=32768,
            )
        return self.http_request(
            "GET", self._with_query(url, params),
            timeout=timeout, follow_redirects=follow_redirects, max_body_bytes=32768,
        )

    def _send_probe(self, url: str, params: dict, method: str) -> tuple[str, str]:
        resp = self._send(url, params, method, timeout=8, follow_redirects=True)
        if resp.status >= 400:
            raise _HttpStatusError(resp.status)
        return resp.text(), resp.url

    @staticmethod
    def _with_query(url: str, params: dict) -> str:
        parsed = urllib.parse.urlparse(url)
        existing = urllib.parse.parse_qs(parsed.query)
        existing.update({k: [v] for k, v in params.items()})
        new_qs = urllib.parse.urlencode(existing, doseq=True)
        return parsed._replace(query=new_qs).geturl()

    # ── ToolAdapter lifecycle ─────────────────────────────────────────────────

    def capture_stdout(self, proc: subprocess.CompletedProcess) -> str:
        return json.dumps(self._vulns)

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
                "type": "vulnerability",
                "value": item["url"],
                "check": item["check"],
                "owasp": item["owasp"],
                "url": item.get("url", ""),
                "param": item.get("param", ""),
                "payload": item.get("payload", ""),
                "severity": item["severity"],
                "cvss_score": item["cvss_score"],
                "description": item["description"],
                "evidence": item.get("evidence", ""),
                "confidence": "HIGH",
            }
            for item in parsed
        ]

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
                raw_output_hash=self.hash_output(str(item)),
            )
            for item in normalized
        ]

    def cleanup(self) -> None:
        self._vulns = []


PluginRegistry.get_instance().register(
    "web_vuln_scan",
    OwaspCheckerAdapter,
    ToolMetadata(
        tool_id="owasp_checker",
        binary_name="",
        binary_version="",
        capabilities=["web_vuln_scan"],
        supported_phases=["vuln_analysis"],
        input_types=["url", "param_list"],
        output_schema="vulnerability_list",
        requirements=[],
        estimated_runtime_s=120,
        risk_level="MEDIUM",
        required_privileges="none",
    ),
)
