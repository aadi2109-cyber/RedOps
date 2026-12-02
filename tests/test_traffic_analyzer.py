"""Passive HTTP traffic analysis: HAR and Caido sources, adapter, containment."""
from __future__ import annotations

import base64
import json
import os
import pathlib
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.adapters.scanning.traffic_analyzer import TrafficAnalyzerAdapter
from redops.core.endpoint_model import TrafficStateStore
from redops.core.option_schemas import sanitize_options
from redops.core.traffic_analysis import Exchange, analyze, host_in_target, mask
from redops.core.traffic_sources import (
    CaidoSource, TrafficSourceError, exchange_from_caido, load_har, parse_har, resolve_har_path,
)

AWS_KEY = "AKIAABCDEFGHIJKLMNOP"
TOKEN = "caido-token-super-secret-value"


def ex(url="https://app.example.com/", status=200, resp=(), req=(), body="", req_body="", method="GET"):
    return Exchange(method=method, url=url, status=status, request_headers=list(req),
                    response_headers=list(resp), response_body=body, request_body=req_body)


def checks(findings):
    return {f["check"] for f in findings}


class TestAnalysis(unittest.TestCase):
    def run_one(self, exchange, host="example.com"):
        return analyze([exchange], host)[0]

    def test_html_without_security_headers(self):
        found = checks(self.run_one(ex(resp=[("Content-Type", "text/html")])))
        self.assertTrue({"missing_header_content_security_policy", "missing_hsts",
                         "missing_clickjacking_protection"} <= found)

    def test_non_html_does_not_need_headers(self):
        self.assertEqual(checks(self.run_one(ex(resp=[("Content-Type", "application/json")]))), set())

    def test_cookie_flags_and_session_severity(self):
        f = self.run_one(ex(resp=[("Set-Cookie", "sessionid=abc; Path=/"), ("Set-Cookie", "theme=dark")]))
        by_name = {x["cookie"]: x for x in f if x["check"] == "cookie_missing_flags"}
        self.assertEqual(by_name["sessionid"]["severity"], "medium")
        self.assertEqual(by_name["theme"]["severity"], "low")
        ok = self.run_one(ex(resp=[("Set-Cookie", "sid=abc; Secure; HttpOnly; SameSite=Lax")]))
        self.assertNotIn("cookie_missing_flags", checks(ok))

    def test_cors_reflected_origin_with_credentials(self):
        f = self.run_one(ex(req=[("Origin", "https://evil.test")], resp=[
            ("Access-Control-Allow-Origin", "https://evil.test"),
            ("Access-Control-Allow-Credentials", "true")]))
        self.assertIn("cors_reflects_origin_with_credentials", checks(f))

    def test_secret_in_url_reports_names_not_values(self):
        f = self.run_one(ex(url="https://app.example.com/cb?access_token=SUPERSECRETVALUE&x=1"))
        item = next(x for x in f if x["check"] == "sensitive_data_in_url")
        self.assertIn("access_token", item["params"])
        self.assertNotIn("SUPERSECRETVALUE", json.dumps(item))
        self.assertNotIn("?", item["url"])

    def test_cleartext_credentials(self):
        f = self.run_one(ex(url="http://app.example.com/login", method="POST", req_body="user=a&password=hunter22"))
        self.assertIn("credentials_over_cleartext_http", checks(f))
        f = self.run_one(ex(url="https://app.example.com/login", method="POST", req_body="user=a&password=x"))
        self.assertNotIn("credentials_over_cleartext_http", checks(f))

    def test_response_secret_is_masked(self):
        f = self.run_one(ex(body=f"var k = '{AWS_KEY}';"))
        item = next(x for x in f if x["check"] == "secret_in_response")
        self.assertEqual(item["secret_type"], "aws_access_key")
        self.assertNotIn(AWS_KEY, json.dumps(item))
        self.assertTrue(mask(AWS_KEY).startswith("AKIA"))

    def test_stack_trace_on_500(self):
        f = self.run_one(ex(status=500, body="Traceback (most recent call last):\n  File x"))
        self.assertIn("verbose_error_stack_trace", checks(f))
        self.assertNotIn("verbose_error_stack_trace", checks(self.run_one(ex(status=200, body="Traceback (most recent call last)"))))

    def test_only_target_host_is_analyzed(self):
        findings, summary = analyze([
            ex(url="https://app.example.com/?token=1"),
            ex(url="https://tracker.thirdparty.test/?token=1"),
            ex(url="https://notexample.com/?token=1"),
        ], "example.com")
        self.assertEqual(summary, {"analyzed": 1, "skipped_out_of_target": 2})
        self.assertTrue(all("example.com" in f["url"] for f in findings))
        self.assertTrue(host_in_target("a.b.example.com", "example.com"))
        self.assertFalse(host_in_target("evilexample.com", "example.com"))

    def test_duplicates_collapse_with_count(self):
        pages = [ex(url=f"https://app.example.com/p{i}", resp=[("Content-Type", "text/html")]) for i in range(5)]
        findings, _ = analyze(pages, "example.com")
        csp = [f for f in findings if f["check"] == "missing_header_content_security_policy"]
        self.assertEqual(len(csp), 1)
        self.assertEqual(csp[0]["occurrences"], 5)


def har(entries):
    return {"log": {"entries": entries}}


def har_entry(url, status=200, resp_headers=(), body=""):
    return {"request": {"method": "GET", "url": url, "headers": []},
            "response": {"status": status, "headers": [{"name": k, "value": v} for k, v in resp_headers],
                         "content": {"text": body}}}


class TestHar(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = pathlib.Path(self.tmp.name).resolve()
        patcher = mock.patch.dict(os.environ, {"REDOPS_CAPTURE_DIR": str(self.dir)})
        patcher.start()
        self.addCleanup(patcher.stop)

    def write(self, name, data):
        path = self.dir / name
        path.write_text(data if isinstance(data, str) else json.dumps(data))
        return path

    def test_parse_skips_malformed_entries(self):
        data = har([har_entry("https://a.example.com/"), {"request": {}}, "junk"])
        self.assertEqual(len(parse_har(data)), 1)

    def test_not_a_har(self):
        with self.assertRaises(TrafficSourceError):
            parse_har({"nope": 1})

    def test_load_relative_to_capture_dir(self):
        self.write("t.har", har([har_entry("https://a.example.com/")]))
        self.assertEqual(len(load_har("t.har")), 1)

    def test_path_confinement(self):
        outside = pathlib.Path(tempfile.mkdtemp()) / "x.har"
        outside.write_text("{}")
        for bad in (str(outside), "../x.har", "/etc/passwd", "t.txt"):
            with self.assertRaises(TrafficSourceError, msg=bad):
                resolve_har_path(bad)

    def test_symlink_out_of_capture_dir_rejected(self):
        outside = pathlib.Path(tempfile.mkdtemp()) / "x.har"
        outside.write_text("{}")
        (self.dir / "link.har").symlink_to(outside)
        with self.assertRaises(TrafficSourceError):
            resolve_har_path("link.har")

    def test_sanitize_options_drops_bad_har_path(self):
        opts = {"har_path": "/etc/passwd"}
        notes = sanitize_options("http_traffic_analysis", opts, "SILENT")
        self.assertNotIn("har_path", opts)
        self.assertTrue(notes)

    def test_adapter_end_to_end_from_har(self):
        self.write("t.har", har([
            har_entry("https://app.example.com/", resp_headers=[("Content-Type", "text/html")], body=AWS_KEY),
            har_entry("https://other.test/", resp_headers=[("Content-Type", "text/html")]),
        ]))
        adapter = TrafficAnalyzerAdapter(silence_threshold_s=0.3, poll_interval_s=0.05, watch_s=2,
                                         state_factory=TrafficStateStore.in_memory)
        proc = adapter.execute("app.example.com", {"har_path": "t.har"})
        findings = adapter.produce_findings(
            adapter.normalize(adapter.parse(adapter.capture_stdout(proc))), "eng-1")
        self.assertTrue(findings)
        self.assertTrue(all(f.type == "web_vulnerability" and f.producing_tool == "traffic_analyzer"
                            for f in findings))
        self.assertTrue(all("other.test" not in f.target for f in findings))
        self.assertNotIn(AWS_KEY, json.dumps([f.evidence for f in findings]))

    def test_adapter_asks_operator_when_no_source(self):
        # No capture configured is a question for the operator, not a quiet failure.
        from redops.core.operator_input import NOT_CONFIGURED, CaptureSilent
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("REDOPS_CAIDO_URL", None)
            adapter = TrafficAnalyzerAdapter(silence_threshold_s=0.3, poll_interval_s=0.05, watch_s=2,
                                         state_factory=TrafficStateStore.in_memory)
            with self.assertRaises(CaptureSilent) as ctx:
                adapter.execute("example.com", {})
        self.assertEqual(ctx.exception.reason, NOT_CONFIGURED)
        self.assertEqual(adapter._results, [])
        self.assertEqual(adapter.report.failed, 0)


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


NODE = {
    "id": "1", "method": "GET", "host": "app.example.com", "port": 443, "path": "/a", "query": "token=abc",
    "isTls": True,
    "raw": b64("GET /a?token=abc HTTP/1.1\r\nHost: app.example.com\r\nOrigin: https://evil.test\r\n\r\n"),
    "response": {"statusCode": 200, "raw": b64(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: nginx/1.18.0\r\nAccess-Control-Allow-Origin: https://evil.test\r\nAccess-Control-Allow-Credentials: true\r\n\r\n<html>hi</html>")},
}


class _FakeCaido(BaseHTTPRequestHandler):
    seen: list = []

    def do_POST(self):  # noqa: N802
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).seen.append((self.headers.get("Authorization"), payload))
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            self.send_response(401)
            self.end_headers()
            return
        after = payload["variables"].get("after")
        page = ({"edges": [{"node": NODE}], "pageInfo": {"hasNextPage": True, "endCursor": "c1"}}
                if after is None else
                {"edges": [{"node": {**NODE, "id": "2", "path": "/b", "query": ""}}],
                 "pageInfo": {"hasNextPage": False, "endCursor": None}})
        body = json.dumps({"data": {"requests": page}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class TestCaido(unittest.TestCase):
    def setUp(self):
        _FakeCaido.seen = []
        self.server = HTTPServer(("127.0.0.1", 0), _FakeCaido)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def test_exchange_from_caido_node(self):
        e = exchange_from_caido(NODE)
        self.assertEqual(e.url, "https://app.example.com/a?token=abc")
        self.assertEqual(e.status, 200)
        self.assertEqual(e.resp_header("server"), "nginx/1.18.0")
        self.assertEqual(e.req_header("origin"), "https://evil.test")
        self.assertIn("hi", e.response_body)

    def test_fetch_paginates_and_filters_by_host(self):
        got = CaidoSource(self.url, TOKEN).fetch("example.com")
        self.assertEqual([e.url.split("?")[0] for e in got],
                         ["https://app.example.com/a", "https://app.example.com/b"])
        self.assertEqual(_FakeCaido.seen[0][1]["variables"]["filter"], 'req.host.cont:"example.com"')

    def test_bad_token_gives_clear_error_without_leaking_it(self):
        with self.assertRaises(TrafficSourceError) as ctx:
            CaidoSource(self.url, "wrong").fetch("example.com")
        self.assertIn("401", str(ctx.exception))
        self.assertNotIn("wrong", str(ctx.exception))

    def test_filter_injection_rejected(self):
        with self.assertRaises(TrafficSourceError):
            CaidoSource(self.url, TOKEN).fetch('x" OR req.host.cont:"')
        self.assertEqual(_FakeCaido.seen, [])

    def test_remote_url_refused_by_default(self):
        for url in ("http://caido.example.com:8080", "http://user:pw@127.0.0.1:8080", "ftp://127.0.0.1"):
            with self.assertRaises(TrafficSourceError, msg=url):
                CaidoSource(url, TOKEN)
        with mock.patch.dict(os.environ, {"REDOPS_CAIDO_ALLOW_REMOTE": "1"}):
            CaidoSource("http://caido.example.com:8080", TOKEN)

    def test_adapter_reads_caido_and_never_stores_token(self):
        env = {"REDOPS_CAIDO_URL": self.url, "REDOPS_CAIDO_TOKEN": TOKEN}
        with mock.patch.dict(os.environ, env):
            adapter = TrafficAnalyzerAdapter(silence_threshold_s=0.3, poll_interval_s=0.05, watch_s=2,
                                         state_factory=TrafficStateStore.in_memory)
            proc = adapter.execute("example.com", {})
        out = adapter.capture_stdout(proc)
        findings = adapter.produce_findings(adapter.normalize(adapter.parse(out)), "eng-1")
        self.assertIn("server_version_disclosure", {f.evidence["check"] for f in findings})
        self.assertIn("cors_reflects_origin_with_credentials", {f.evidence["check"] for f in findings})
        self.assertNotIn(TOKEN, out)
        self.assertTrue(all(f.evidence["capture_source"] == "caido" for f in findings))


if __name__ == "__main__":
    unittest.main()
