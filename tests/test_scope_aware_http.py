"""Ticket 01: every engagement HTTP request and redirect is scope-checked at send time.

Network use is limited to a throwaway HTTP server on 127.0.0.1. Rejection tests
use a connection factory that fails the test if it is ever called, proving no
connection is attempted for a rejected destination.
"""
from __future__ import annotations

import ast
import asyncio
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from redops.core.event_bus import EventBus
from redops.core.events import HTTP_REQUEST_AUTHORIZED, SCOPE_REJECTED
from redops.core.execution_engine import ExecutionEngine
from redops.core.planner import Task
from redops.core.scope_aware_http import DestinationRejected, ScopedHttpClient, redact_url
from redops.core.scope_gate import ScopeDefinition, ScopeGate
from redops.adapters.scanning.form_crawler import FormCrawlerAdapter
from redops.adapters.scanning.owasp_checker import OwaspCheckerAdapter
from redops.adapters.exploitation.custom_request import CustomRequestAdapter
from redops.adapters.exploitation.credential_check import CredentialCheckAdapter
from redops.adapters.exploitation.ssrf_probe import SsrfProbeAdapter
from redops.adapters.exploitation.cmdi_probe import CmdiProbeAdapter


class _Handler(BaseHTTPRequestHandler):
    redirects: dict[str, str] = {}
    seen: list[tuple[str, str, str]] = []  # (method, path, Host header)

    def _respond(self):
        type(self).seen.append((self.command, self.path, self.headers.get("Host", "")))
        target = type(self).redirects.get(self.path.split("?")[0])
        if target:
            self.send_response(302)
            self.send_header("Location", target)
            self.end_headers()
            return
        body = (
            b"<html><form action='/login' method='post'><input name='user'></form>"
            b"<a href='/item?id=1'>x</a><a href='http://evil.example/steal?q=1'>y</a></html>"
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_OPTIONS = _respond

    def log_message(self, *args):
        pass


class _Fixture:
    def __enter__(self):
        _Handler.redirects = {}
        _Handler.seen = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def _gate(**kw) -> ScopeGate:
    return ScopeGate(ScopeDefinition(**kw), enforce_ports=True)


def _no_network(dest, timeout):
    raise AssertionError(f"connection attempted to rejected destination {dest}")


def _resolver(table):
    def resolve(host, port):
        if host not in table:
            raise OSError(f"NXDOMAIN {host}")
        return table[host]
    return resolve


class TestAuthorization(unittest.TestCase):
    """Rejections happen before any connection is made."""

    def setUp(self):
        self.gate = _gate(
            domains=["app.test"], cidr_ranges=["203.0.113.0/24", "127.0.0.0/8", "::1/128"],
            denied_cidr_ranges=["203.0.113.66/32", "10.0.0.0/8"], allowed_ports=[80, 443, 8080],
        )
        self.client = ScopedHttpClient(
            self.gate,
            resolver=_resolver({
                "app.test": ["203.0.113.10"],
                "rebind.app.test": ["203.0.113.10", "203.0.113.66"],
                "internal.app.test": ["10.1.2.3"],
                "meta.app.test": ["169.254.169.254"],
                "public.app.test": ["93.184.216.34"],
            }),
            connection_factory=_no_network,
        )

    def assertRejected(self, url):
        with self.assertRaises(DestinationRejected, msg=url):
            self.client.get(url)

    def test_in_scope_destination_is_authorized(self):
        dest = self.client.authorize("http://app.test/path?q=1")
        self.assertEqual((dest.host, dest.port, dest.address), ("app.test", 80, "203.0.113.10"))
        self.assertEqual(dest.path, "/path?q=1")
        dest = self.client.authorize("https://app.test:8080/")
        self.assertEqual((dest.port, dest.host_header), (8080, "app.test:8080"))

    def test_cross_domain_url_rejected(self):
        self.assertRejected("http://evil.example/")
        self.assertRejected("http://app.test.evil.example/")

    def test_disallowed_and_default_ports(self):
        self.assertRejected("http://app.test:22/")
        # https default 443 is allowed; an implicit port is still checked.
        gate = _gate(domains=["app.test"], allowed_ports=[8080])
        client = ScopedHttpClient(gate, resolver=_resolver({"app.test": ["93.184.216.34"]}),
                                  connection_factory=_no_network)
        with self.assertRaises(DestinationRejected):
            client.get("http://app.test/")
        with self.assertRaises(DestinationRejected):
            client.get("https://app.test/")

    def test_malformed_urls_fail_safely(self):
        for url in [
            "http://app.test:99999/", "http://app.test:abc/", "http://app.test:-1/",
            "http://user:pw@app.test/", "http://evil.example@app.test/",
            "http://%61pp.test/", "ftp://app.test/", "file:///etc/passwd",
            "gopher://app.test/", "//app.test/", "app.test", "", "http:///nohost",
            "http://app.test/\r\nX-Injected: 1", "http://[::1/",
        ]:
            self.assertRejected(url)

    def test_ip_literals(self):
        self.assertEqual(self.client.authorize("http://203.0.113.10/").address, "203.0.113.10")
        self.assertEqual(self.client.authorize("http://[::1]:8080/").host_header, "[::1]:8080")
        self.assertRejected("http://198.51.100.1/")         # not in any allowed range
        self.assertRejected("http://203.0.113.66/")         # explicitly denied
        self.assertRejected("http://2130706433/")           # decimal form of 127.0.0.1
        self.assertRejected("http://0x7f000001/")           # hex form
        self.assertRejected("http://[::ffff:10.0.0.1]/")    # IPv4-mapped denied address

    def test_resolution_checks_every_address(self):
        self.assertRejected("http://rebind.app.test/")      # one answer is denied
        self.assertRejected("http://internal.app.test/")    # denied private range
        self.assertRejected("http://meta.app.test/")        # link-local, not authorized
        self.assertRejected("http://missing.app.test/")     # NXDOMAIN fails closed
        self.assertEqual(self.client.authorize("http://public.app.test/").address, "93.184.216.34")

    def test_non_public_resolution_needs_explicit_cidr(self):
        gate = _gate(domains=["app.test"])
        client = ScopedHttpClient(gate, resolver=_resolver({"app.test": ["127.0.0.1"]}),
                                  connection_factory=_no_network)
        with self.assertRaises(DestinationRejected):
            client.get("http://app.test/")

    def test_empty_resolution_fails_closed(self):
        client = ScopedHttpClient(self.gate, resolver=lambda h, p: [], connection_factory=_no_network)
        with self.assertRaises(DestinationRejected):
            client.get("http://app.test/")

    def test_decisions_are_recorded_redacted(self):
        self.client.authorize("http://app.test/a?token=s3cret&id=7")
        with self.assertRaises(DestinationRejected):
            self.client.authorize("http://admin:hunter2@evil.example/?password=x")
        decisions = self.client.drain_decisions()
        self.assertEqual([d["decision"] for d in decisions], ["allowed", "rejected"])
        flat = repr(decisions)
        for secret in ("s3cret", "hunter2", "admin", "password=x"):
            self.assertNotIn(secret, flat)
        self.assertIn("token=%5Bredacted%5D", decisions[0]["url"])
        self.assertEqual(self.client.drain_decisions(), [])

    def test_redact_url(self):
        self.assertEqual(redact_url("https://u:p@h.test:8443/x?a=1&b=2#frag"),
                         "https://h.test:8443/x?a=%5Bredacted%5D&b=%5Bredacted%5D")


class TestSendingAndRedirects(unittest.TestCase):
    """Against a local fixture server."""

    def _client(self, port, **scope):
        scope.setdefault("domains", ["localhost", "app.test"])
        scope.setdefault("cidr_ranges", ["127.0.0.0/8"])
        scope.setdefault("allowed_ports", [port])
        return ScopedHttpClient(
            _gate(**scope),
            resolver=_resolver({"localhost": ["127.0.0.1"], "app.test": ["127.0.0.1"]}),
        )

    def test_in_scope_request_works(self):
        with _Fixture() as fx:
            resp = self._client(fx.port).get(f"http://127.0.0.1:{fx.port}/")
            self.assertEqual(resp.status, 200)
            self.assertIn(b"<form", resp.body)
            self.assertEqual(resp.header("content-type"), "text/html")

    def test_connects_to_validated_address_with_original_host(self):
        with _Fixture() as fx:
            self._client(fx.port).get(f"http://app.test:{fx.port}/hello")
            self.assertEqual(_Handler.seen, [("GET", "/hello", f"app.test:{fx.port}")])

    def test_in_scope_redirect_is_followed(self):
        with _Fixture() as fx:
            _Handler.redirects = {"/start": "/landing"}
            resp = self._client(fx.port).get(f"http://127.0.0.1:{fx.port}/start", follow_redirects=True)
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.url, f"http://127.0.0.1:{fx.port}/landing")
            self.assertEqual(len(resp.history), 1)

    def test_redirects_are_not_followed_by_default(self):
        with _Fixture() as fx:
            _Handler.redirects = {"/start": "http://evil.example/"}
            resp = self._client(fx.port).get(f"http://127.0.0.1:{fx.port}/start")
            self.assertEqual(resp.status, 302)
            self.assertEqual(resp.header("location"), "http://evil.example/")

    def test_out_of_scope_redirects_are_rejected(self):
        for location in [
            "http://evil.example/",                 # other host
            "http://127.0.0.1:{port_other}/",       # disallowed port
            "http://10.0.0.5/",                     # private address outside scope
            "http://[::1]:{port}/",                 # loopback v6, not authorized here
            "ftp://127.0.0.1/",                     # scheme change
        ]:
            with self.subTest(location=location), _Fixture() as fx:
                _Handler.redirects = {"/start": location.format(port=fx.port, port_other=fx.port + 1)}
                client = self._client(fx.port)
                with self.assertRaises(DestinationRejected):
                    client.get(f"http://127.0.0.1:{fx.port}/start", follow_redirects=True)
                self.assertEqual(len(_Handler.seen), 1, "only the first, in-scope hop was sent")
                decisions = client.drain_decisions()
                self.assertEqual([d["decision"] for d in decisions], ["allowed", "rejected"])

    def test_redirect_loop_is_bounded(self):
        with _Fixture() as fx:
            _Handler.redirects = {"/a": "/b", "/b": "/a"}
            with self.assertRaises(DestinationRejected):
                self._client(fx.port).get(f"http://127.0.0.1:{fx.port}/a", follow_redirects=True,
                                          max_redirects=3)
            self.assertEqual(len(_Handler.seen), 4)


class TestAdapters(unittest.TestCase):
    def test_adapters_fail_closed_without_client(self):
        adapter = FormCrawlerAdapter()
        with self.assertRaises(Exception):
            adapter.http()

    def test_form_crawler_skips_out_of_scope_url_options(self):
        with _Fixture() as fx:
            adapter = FormCrawlerAdapter()
            adapter.http_client = ScopedHttpClient(_gate(
                domains=["localhost"], cidr_ranges=["127.0.0.0/8"], allowed_ports=[fx.port],
            ))
            adapter.execute("127.0.0.1", {
                "port": fx.port,
                "urls": [f"http://127.0.0.1:{fx.port}/page", f"http://evil.example:{fx.port}/page",
                         f"http://127.0.0.1:{fx.port + 1}/page"],
            })
            paths = [p for _, p, _ in _Handler.seen]
            self.assertEqual(paths, ["/page", "/"])
            rejected = [d for d in adapter.http_client.drain_decisions() if d["decision"] == "rejected"]
            self.assertEqual(len(rejected), 1)  # evil.example; the wrong-port URL belongs to another port pass
            # The off-site link in the page is reported as a finding, never fetched.
            self.assertTrue(any("evil.example" in r["url"] for r in adapter._results))

    def test_owasp_checker_never_contacts_out_of_scope_targets(self):
        with _Fixture() as fx:
            adapter = OwaspCheckerAdapter()
            adapter.http_client = ScopedHttpClient(_gate(
                domains=["localhost"], cidr_ranges=["127.0.0.0/8"], allowed_ports=[fx.port],
            ))
            _Handler.redirects = {"/go": "http://evil.redops.test/"}
            adapter.execute("127.0.0.1", {
                "port": fx.port,
                "targets": [
                    {"url": f"http://127.0.0.1:{fx.port}/go", "params": ["next"], "method": "GET"},
                    {"url": f"http://evil.example:{fx.port}/form", "params": ["q"], "method": "GET"},
                ],
            })
            hosts = {h for _, _, h in _Handler.seen}
            self.assertEqual(hosts, {f"127.0.0.1:{fx.port}"})
            decisions = adapter.http_client.drain_decisions()
            self.assertTrue(any(d["decision"] == "rejected" and "evil.example" in d["url"] for d in decisions))
            # The open-redirect probe reads Location without following it.
            self.assertTrue(any(v["check"] == "open_redirect" for v in adapter._vulns))

    def test_custom_request_never_contacts_out_of_scope_targets(self):
        with _Fixture() as fx:
            adapter = CustomRequestAdapter()
            adapter.http_client = ScopedHttpClient(_gate(
                domains=["localhost"], cidr_ranges=["127.0.0.0/8"], allowed_ports=[fx.port],
            ))
            adapter.execute("evil.example", {"port": fx.port, "path": "/"})
            self.assertEqual(_Handler.seen, [])  # no connection was ever attempted
            decisions = adapter.http_client.drain_decisions()
            self.assertTrue(any(d["decision"] == "rejected" for d in decisions))

    def test_custom_request_sends_the_crafted_request_and_captures_the_response(self):
        with _Fixture() as fx:
            adapter = CustomRequestAdapter()
            adapter.http_client = ScopedHttpClient(_gate(
                domains=["localhost"], cidr_ranges=["127.0.0.0/8"], allowed_ports=[fx.port],
            ))
            adapter.execute("127.0.0.1", {
                "port": fx.port, "path": "/login", "method": "POST", "body": "user=admin",
            })
            self.assertEqual(_Handler.seen, [("POST", "/login", f"127.0.0.1:{fx.port}")])

    def test_credential_check_never_contacts_out_of_scope_targets(self):
        with _Fixture() as fx:
            adapter = CredentialCheckAdapter()
            adapter.http_client = ScopedHttpClient(_gate(
                domains=["localhost"], cidr_ranges=["127.0.0.0/8"], allowed_ports=[fx.port],
            ))
            adapter.execute("evil.example", {"port": fx.port, "path": "/login"})
            self.assertEqual(_Handler.seen, [])
            decisions = adapter.http_client.drain_decisions()
            self.assertTrue(any(d["decision"] == "rejected" for d in decisions))

    def test_credential_check_sends_fingerprint_then_attempts(self):
        with _Fixture() as fx:
            adapter = CredentialCheckAdapter()
            adapter.http_client = ScopedHttpClient(_gate(
                domains=["localhost"], cidr_ranges=["127.0.0.0/8"], allowed_ports=[fx.port],
            ))
            adapter.execute("127.0.0.1", {"port": fx.port, "path": "/login"})
            # The real test server returns 200 for every POST, so the fingerprint and
            # every one of the 10 default-credential attempts count as failures (no hit).
            self.assertEqual(len(_Handler.seen), 11)
            self.assertTrue(all(method == "POST" and path == "/login" for method, path, _ in _Handler.seen))

    def test_ssrf_probe_never_contacts_out_of_scope_targets(self):
        with _Fixture() as fx:
            adapter = SsrfProbeAdapter()
            adapter.http_client = ScopedHttpClient(_gate(
                domains=["localhost"], cidr_ranges=["127.0.0.0/8"], allowed_ports=[fx.port],
            ))
            adapter.execute("127.0.0.1", {
                "targets": [
                    {"url": f"http://evil.example:{fx.port}/fetch", "params": ["url"], "method": "GET"},
                ],
            })
            self.assertEqual(_Handler.seen, [])
            decisions = adapter.http_client.drain_decisions()
            self.assertTrue(any(d["decision"] == "rejected" for d in decisions))

    def test_ssrf_probe_sends_every_payload_to_an_in_scope_target(self):
        with _Fixture() as fx:
            adapter = SsrfProbeAdapter()
            adapter.http_client = ScopedHttpClient(_gate(
                domains=["localhost"], cidr_ranges=["127.0.0.0/8"], allowed_ports=[fx.port],
            ))
            adapter.execute("127.0.0.1", {
                "targets": [
                    {"url": f"http://127.0.0.1:{fx.port}/fetch", "params": ["url"], "method": "GET"},
                ],
            })
            # The real test server's static body has no metadata markers, so every
            # one of the 3 cloud-metadata payloads is tried for the 1 parameter.
            self.assertEqual(len(_Handler.seen), 3)
            self.assertTrue(all(method == "GET" and path.startswith("/fetch") for method, path, _ in _Handler.seen))

    def test_cmdi_probe_never_contacts_out_of_scope_targets(self):
        with _Fixture() as fx:
            adapter = CmdiProbeAdapter()
            adapter.http_client = ScopedHttpClient(_gate(
                domains=["localhost"], cidr_ranges=["127.0.0.0/8"], allowed_ports=[fx.port],
            ))
            adapter.execute("127.0.0.1", {
                "targets": [
                    {"url": f"http://evil.example:{fx.port}/run", "params": ["cmd"], "method": "GET"},
                ],
            })
            self.assertEqual(_Handler.seen, [])
            decisions = adapter.http_client.drain_decisions()
            self.assertTrue(any(d["decision"] == "rejected" for d in decisions))

    def test_cmdi_probe_sends_marker_then_timing_payloads_to_an_in_scope_target(self):
        with _Fixture() as fx:
            adapter = CmdiProbeAdapter()
            adapter.http_client = ScopedHttpClient(_gate(
                domains=["localhost"], cidr_ranges=["127.0.0.0/8"], allowed_ports=[fx.port],
            ))
            adapter.execute("127.0.0.1", {
                "targets": [
                    {"url": f"http://127.0.0.1:{fx.port}/run", "params": ["cmd"], "method": "GET"},
                ],
            })
            # The real test server's static body never reflects the marker and
            # never actually sleeps, so every probe (5 marker + 1 baseline +
            # 5 timing) runs and none confirms.
            self.assertEqual(len(_Handler.seen), 11)
            self.assertTrue(all(method == "GET" and path.startswith("/run") for method, path, _ in _Handler.seen))


class _OneAdapterRegistry:
    def __init__(self, adapter):
        self._adapter = adapter

    def resolve(self, capability, target_type, opsec):
        return self._adapter


class TestExecutionEngineWiring(unittest.TestCase):
    def test_engine_attaches_client_and_publishes_decisions(self):
        EventBus.reset()
        bus = EventBus.get_instance()
        events = []
        bus.subscribe(SCOPE_REJECTED, events.append)
        bus.subscribe(HTTP_REQUEST_AUTHORIZED, events.append)
        with _Fixture() as fx:
            gate = _gate(domains=["localhost"], cidr_ranges=["127.0.0.0/8"], allowed_ports=[fx.port])
            engine = ExecutionEngine(gate, _OneAdapterRegistry(FormCrawlerAdapter()), bus)
            task = Task(capability="web_param_discovery", target="127.0.0.1", phase="scanning",
                        engagement_id="eng-1",
                        options={"port": fx.port, "urls": [f"http://evil.example:{fx.port}/?token=s3cretvalue"]})
            result = asyncio.run(engine.execute_task(task))
        self.assertIn(result.status, ("success", "zero_results"))
        rejected = [e for e in events if e.type == SCOPE_REJECTED and e.publisher == "scope_aware_http"]
        allowed = [e for e in events if e.type == HTTP_REQUEST_AUTHORIZED]
        self.assertEqual(len(rejected), 1)
        self.assertNotIn("s3cretvalue", repr(rejected[0].payload))
        self.assertEqual(rejected[0].engagement_id, "eng-1")
        self.assertGreaterEqual(len(allowed), 1)
        EventBus.reset()


# Engagement traffic must go through ScopedHttpClient. Anything listed here talks
# to a fixed third-party service, never to an engagement target.
_HTTP_MODULES = {"urllib.request", "http.client", "requests", "httpx", "aiohttp", "socket", "urllib3"}
_ALLOWED_DIRECT_HTTP = {
    "redops/adapters/scanning/nvd_cve.py",  # public NVD CVE API, not the target
}


class TestNoDirectHttpInAdapters(unittest.TestCase):
    def test_adapters_do_not_import_http_libraries(self):
        root = Path(__file__).resolve().parent.parent
        offenders = []
        for path in sorted((root / "redops" / "adapters").rglob("*.py")):
            rel = path.relative_to(root).as_posix()
            if rel in _ALLOWED_DIRECT_HTTP:
                continue
            for node in ast.walk(ast.parse(path.read_text(), filename=rel)):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module] + [f"{node.module}.{a.name}" for a in node.names]
                if any(n in _HTTP_MODULES or n.split(".")[0] in {"requests", "httpx", "aiohttp", "urllib3"}
                       for n in names):
                    offenders.append(f"{rel}:{node.lineno}")
        self.assertEqual(offenders, [], "adapters must use ScopedHttpClient for engagement HTTP")


if __name__ == "__main__":
    unittest.main()
