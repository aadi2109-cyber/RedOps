"""Client asset store and client-side analysis: masking, checks, store safety, adapter, Caido full bodies.

All assets are synthetic. Secret-shaped values are assembled at runtime so no
real-looking credential sits in the repository.
"""
from __future__ import annotations

import base64
import json
import os
import pathlib
import sqlite3
import stat
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.adapters.scanning.asset_analyzer import AssetAnalyzerAdapter
from redops.core.asset_analysis import analyze_asset, classify, entropy, extract_endpoints, find_secrets, mask_secrets
from redops.core.asset_store import AssetStore, clean_url
from redops.core.operator_input import NO_TRAFFIC_FOR_TARGET, NOT_CONFIGURED, SOURCE_ERROR, CaptureSilent
from redops.core.capability_registry import CAPABILITY_REGISTRY, TOOL_ALIASES
from redops.core.option_schemas import sanitize_options
from redops.core.target import TARGET_CAPABILITY_MAP
from redops.core.traffic_sources import CaidoSource
from redops.persistence import MIGRATIONS

AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
STRIPE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
GENERIC = "Zx9" + "qL2vR8tYw4mKp7Nc3Hs"  # high entropy, no vendor prefix
PEM = ("-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretkeybodyline1\n"
       "secretkeybodyline2\n-----END RSA " + "PRIVATE KEY-----")
TOKEN = "caido-token-super-secret-value"


def checks(result):
    return {f["check"] for f in result.findings}


def js(text, url="https://app.example.com/static/app.js"):
    return analyze_asset(url, "js", text, target_host="example.com")


class TestMasking(unittest.TestCase):
    def test_vendor_keys_and_pem_body_are_masked(self):
        text = f"var a='{AWS_KEY}'; var s='{STRIPE}';\nconst k = `{PEM}`;"
        masked = mask_secrets(text)
        for secret in (AWS_KEY, STRIPE, "secretkeybodyline1", "secretkeybodyline2"):
            self.assertNotIn(secret, masked.text)
        self.assertIn("AKIA…[20 chars]", masked.text)
        self.assertEqual({h.label for h in masked.hits}, {"aws_access_key", "stripe_secret_key", "private_key"})

    def test_generic_assignment_needs_entropy_and_no_placeholder(self):
        self.assertEqual([h.label for h in find_secrets(f'apiKey: "{GENERIC}"')], ["hardcoded_credential"])
        self.assertEqual(find_secrets('apiKey: "YOUR_API_KEY_HERE_xxxx"'), [])
        self.assertEqual(find_secrets('token = "aaaaaaaaaaaaaaaaaaaa"'), [])  # low entropy
        self.assertEqual(find_secrets('csrfToken: "${process.env.TOKEN}"'), [])
        self.assertGreater(entropy(GENERIC), 3.5)

    def test_comment_credentials_and_bearer(self):
        labels = {h.label for h in find_secrets("// admin password: Sup3rS3cret!\nh = 'Bearer abcDEF123456ghiJKL'")}
        self.assertEqual(labels, {"credential_in_comment", "bearer_or_basic_credential"})

    def test_snippet_offsets_never_expose_a_secret(self):
        text = f"x = '{AWS_KEY}'; el.innerHTML = location.hash;"
        masked = mask_secrets(text)
        start = text.index("el.innerHTML")
        self.assertEqual(masked.snippet(start, len(text)), "el.innerHTML = location.hash;")
        # a range that starts inside the secret snaps to the placeholder, not to raw bytes
        inside = text.index(AWS_KEY) + 6
        self.assertNotIn(AWS_KEY[6:], masked.snippet(inside, len(text)))

    def test_string_concatenation_is_not_url_credentials(self):
        self.assertEqual(find_secrets('u = "https://"+user+"@"+host'), [])
        self.assertEqual([h.label for h in find_secrets("https://admin:hunter22@db.example.com/")],
                         ["url_credentials"])


class TestClassify(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual(classify("https://a/x.js", "application/javascript; charset=utf-8"), "js")
        self.assertEqual(classify("https://a/x", "text/html"), "html")
        self.assertEqual(classify("https://a/s.css", "text/css"), "css")
        self.assertEqual(classify("https://a/app.js.map", "application/json"), "sourcemap")
        self.assertEqual(classify("https://a/app.js", ""), "js")
        self.assertIsNone(classify("https://a/api/users", "application/json"))
        self.assertIsNone(classify("https://a/logo.png", "image/png"))


class TestChecks(unittest.TestCase):
    def test_secret_findings_are_masked(self):
        r = js(f"const cfg = {{ key: '{AWS_KEY}' }};")
        f = next(x for x in r.findings if x["check"] == "secret_in_client_asset")
        self.assertEqual((f["secret_type"], f["severity"], f["category"]), ("aws_access_key", "high", "secret"))
        self.assertNotIn(AWS_KEY, json.dumps(r.findings))

    def test_google_key_is_lower_risk(self):
        r = js("var k='AIza" + "SyA1234567890abcdefghijklmnopqrstuv';")
        f = next(x for x in r.findings if x["check"] == "secret_in_client_asset")
        self.assertEqual(f["severity"], "low")

    def test_dom_xss_same_statement_and_one_hop(self):
        self.assertIn("dom_xss_candidate", checks(js("document.getElementById('o').innerHTML = location.hash.slice(1);")))
        self.assertIn("dom_xss_candidate", checks(js("eval(decodeURIComponent(document.URL.split('#')[1]))")))
        r = js("var q = new URLSearchParams(location.search).get('q');\nfoo();\n$('#r').html(q);")
        self.assertIn("dom_xss_candidate", checks(r))
        self.assertEqual(next(f for f in r.findings if f["check"] == "dom_xss_candidate")["confidence"], "LOW")

    def test_dom_xss_no_false_positive_on_static_or_unrelated(self):
        self.assertNotIn("dom_xss_candidate", checks(js("el.innerHTML = '<b>hi</b>';\nvar h = location.hash;")))
        self.assertNotIn("dom_xss_candidate", checks(js("setTimeout(function(){ go(location.hash) }, 10);")))
        self.assertNotIn("dom_xss_candidate", checks(js("if (location.href == x) { y(); }")))

    def test_postmessage(self):
        bad = js("window.addEventListener('message', function(e){ document.body.innerHTML = e.data; });")
        self.assertIn("postmessage_listener_without_origin_check", checks(bad))
        ok = js("window.addEventListener('message', function(e){ if (e.origin !== 'https://app.example.com') return; });")
        self.assertNotIn("postmessage_listener_without_origin_check", checks(ok))
        self.assertIn("postmessage_wildcard_target", checks(js("parent.postMessage({t: tok}, '*');")))

    def test_web_storage(self):
        r = js("localStorage.setItem('access_token', t); localStorage.setItem('theme', 'dark');")
        hits = [f for f in r.findings if f["check"] == "sensitive_data_in_web_storage"]
        self.assertEqual([h["key"] for h in hits], ["access_token"])
        self.assertEqual(hits[0]["severity"], "medium")

    def test_source_maps_and_internal_hosts(self):
        r = js("x();\n//# sourceMappingURL=app.js.map\nfetch('http://10.0.3.7:8080/x'); y('https://api.corp/z')")
        self.assertIn("source_map_reference", checks(r))
        f = next(x for x in r.findings if x["check"] == "source_map_reference")
        self.assertEqual(f["map_url"], "https://app.example.com/static/app.js.map")
        internal = next(x for x in r.findings if x["check"] == "internal_endpoint_disclosure")
        self.assertEqual(set(internal["hosts"]), {"10.0.3.7", "api.corp"})
        exposed = analyze_asset("https://app.example.com/app.js.map", "sourcemap", "{}", target_host="example.com")
        self.assertIn("source_map_exposed", checks(exposed))

    def test_html_checks(self):
        page = ('<html><script src="https://cdn.thirdparty.test/lib.js"></script>'
                '<script src="https://cdn.thirdparty.test/ok.js" integrity="sha384-abc"></script>'
                '<script src="/local.js"></script>'
                '<a href="https://other.test/" target="_blank">x</a>'
                '<a href="https://other.test/" target="_blank" rel="noopener">y</a>'
                '<script>var a = 1;</script></html>')
        r = analyze_asset("https://app.example.com/", "html", page, target_host="example.com",
                          csp="default-src 'self'; script-src 'self' 'unsafe-inline'")
        self.assertTrue({"missing_subresource_integrity", "unsafe_target_blank", "csp_allows_inline_script"} <= checks(r))
        self.assertEqual(len([f for f in r.findings if f["check"] == "missing_subresource_integrity"]), 1)
        self.assertEqual({t["url"]: t["has_integrity"] for t in r.third_party},
                         {"https://cdn.thirdparty.test/lib.js": False, "https://cdn.thirdparty.test/ok.js": True})
        nonce = analyze_asset("https://app.example.com/", "html", page, target_host="example.com",
                              csp="script-src 'self' 'unsafe-inline' 'nonce-r4nd0m'")
        self.assertNotIn("csp_allows_inline_script", checks(nonce))

    def test_endpoint_extraction(self):
        eps = extract_endpoints("fetch('/api/v1/users/' + id); axios.post(\"/graphql\", q); "
                                "x.open('GET', '/internal/health'); var r = '/admin/settings';")
        self.assertTrue({"/api/v1/users/", "/graphql", "/internal/health", "/admin/settings"} <= set(eps))

    def test_hostile_input_is_bounded(self):
        r = js("a" * 2_000_000 + "innerHTML=" * 50_000)
        self.assertIsInstance(r.findings, list)


class _StoreCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name).resolve() / "assets"
        self.conn = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
        self.store = AssetStore(self.conn, self.root)

    def all_bytes(self) -> bytes:
        return b"".join(p.read_bytes() for p in self.root.rglob("*") if p.is_file())


class TestStore(_StoreCase):
    def test_masked_at_rest_content_addressed_private(self):
        rec = self.store.put("eng-1", "https://app.example.com/app.js", "js", f"var k='{AWS_KEY}';{PEM}")
        self.assertEqual((rec.status, rec.version, rec.secrets_masked), ("new", 1, 2))
        on_disk = self.all_bytes()
        for secret in (AWS_KEY, "secretkeybodyline1"):
            self.assertNotIn(secret.encode(), on_disk)
        path = self.root / "eng-1" / rec.stored_sha256[:2] / rec.stored_sha256
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.root / "eng-1").stat().st_mode), 0o700)
        self.assertIn("AKIA…[20 chars]", self.store.read("eng-1", rec.stored_sha256))
        self.assertNotEqual(rec.original_sha256, rec.stored_sha256)

    def test_versions_unchanged_and_changed(self):
        url = "https://app.example.com/app.js"
        self.assertEqual(self.store.put("e", url, "js", "a()").status, "new")
        self.assertEqual(self.store.put("e", url, "js", "a()").status, "unchanged")
        changed = self.store.put("e", url, "js", "b()")
        self.assertEqual((changed.status, changed.version), ("changed", 2))
        self.assertEqual([a["version"] for a in self.store.assets("e")], [1, 2])
        # another engagement starts fresh
        self.assertEqual(self.store.put("other", url, "js", "a()").status, "new")

    def test_cap_indexes_but_does_not_store(self):
        small = AssetStore(self.conn, self.root, max_bytes=10)
        rec = small.put("e", "https://app.example.com/big.js", "js", "x" * 100)
        self.assertEqual((rec.status, rec.stored_sha256), ("not_stored", ""))
        self.assertEqual(len(small.assets("e")), 1)
        self.assertEqual(self.all_bytes(), b"")

    def test_third_party_indexed_without_body(self):
        self.store.add_third_party("e", "https://cdn.thirdparty.test/lib.js", "js", False)
        self.store.add_third_party("e", "https://cdn.thirdparty.test/lib.js", "js", True)
        rows = self.store.assets("e")
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["third_party"] and rows[0]["has_integrity"])
        self.assertEqual(rows[0]["stored_sha256"], "")
        self.assertFalse(self.root.exists())

    def test_url_secrets_and_engagement_id_cannot_escape(self):
        self.assertNotIn("SECRETVAL", clean_url("https://app.example.com/a.js?access_token=SECRETVAL"))
        rec = self.store.put("../../etc", "https://app.example.com/a.js", "js", "a()")
        written = [p for p in self.root.rglob("*") if p.is_file()]
        self.assertEqual(len(written), 1)
        self.assertIn(self.root, written[0].parents)
        self.assertTrue(rec.stored_sha256)

    def test_delete_engagement(self):
        self.store.put("e", "https://app.example.com/a.js", "js", "a()")
        self.store.put("keep", "https://app.example.com/a.js", "js", "a()")
        self.assertEqual(self.store.delete_engagement("e"), 1)
        self.assertEqual(self.store.assets("e"), [])
        self.assertFalse((self.root / "e").exists())
        self.assertEqual(len(self.store.assets("keep")), 1)


def har_entry(url, ctype, body, status=200, csp=None):
    headers = [{"name": "Content-Type", "value": ctype}]
    if csp:
        headers.append({"name": "Content-Security-Policy", "value": csp})
    return {"request": {"method": "GET", "url": url, "headers": []},
            "response": {"status": status, "headers": headers, "content": {"text": body}}}


APP_JS = f"var cfg={{k:'{AWS_KEY}'}};\ndocument.getElementById('o').innerHTML = location.hash;\nfetch('/api/v2/orders');"


class TestAdapter(_StoreCase):
    def setUp(self):
        super().setUp()
        self.cap = pathlib.Path(self.tmp.name).resolve() / "captures"
        self.cap.mkdir()
        patcher = mock.patch.dict(os.environ, {"REDOPS_CAPTURE_DIR": str(self.cap)})
        patcher.start()
        self.addCleanup(patcher.stop)

    def write_har(self, entries, name="t.har"):
        (self.cap / name).write_text(json.dumps({"log": {"entries": entries}}))
        return name

    def run_adapter(self, entries, engagement="eng-1"):
        name = self.write_har(entries)
        a = AssetAnalyzerAdapter(store_factory=lambda: _NoClose(self.conn, self.root))
        proc = a.execute("app.example.com", {"har_path": name})
        raw = a.capture_stdout(proc)
        return a, raw, a.produce_findings(a.normalize(a.parse(raw)), engagement)

    def test_end_to_end_findings_store_and_no_secret_leak(self):
        big = "/* pad */" * 40_000 + f"var late='{STRIPE}';"  # > 256 KB: the old body cap would miss it
        a, raw, findings = self.run_adapter([
            har_entry("https://app.example.com/static/app.js", "application/javascript", APP_JS),
            har_entry("https://app.example.com/static/big.js", "application/javascript", big),
            har_entry("https://app.example.com/api/me", "application/json", f'{{"k":"{AWS_KEY}"}}'),
            har_entry("https://cdn.thirdparty.test/x.js", "application/javascript", f"var z='{AWS_KEY}'"),
            har_entry("https://app.example.com/missing.js", "application/javascript", "e()", status=404),
        ])
        types = {f.type for f in findings}
        self.assertEqual(types, {"exposed_secret", "client_side_vulnerability"})
        self.assertTrue(all(f.producing_tool == "asset_analyzer" for f in findings))
        self.assertTrue(all("thirdparty" not in f.target for f in findings))
        stripe = [f for f in findings if f.evidence.get("secret_type") == "stripe_secret_key"]
        self.assertEqual(len(stripe), 1)
        blob = json.dumps([f.evidence for f in findings]) + raw
        for secret in (AWS_KEY, STRIPE):
            self.assertNotIn(secret, blob)
            self.assertNotIn(secret.encode(), self.all_bytes())
        stored = {r["url"]: r for r in AssetStore(self.conn, self.root).assets("eng-1")}
        self.assertEqual(set(stored), {"https://app.example.com/static/app.js", "https://app.example.com/static/big.js"})
        self.assertIn("/api/v2/orders", stored["https://app.example.com/static/app.js"]["endpoints"])
        self.assertTrue(all("_key" not in f.evidence for f in findings))

    def test_same_file_is_not_reported_twice_but_a_change_is(self):
        entry = har_entry("https://app.example.com/static/app.js", "application/javascript", APP_JS)
        _, _, first = self.run_adapter([entry])
        self.assertTrue(first)
        _, _, again = self.run_adapter([entry])
        self.assertEqual(again, [])
        _, _, other_engagement = self.run_adapter([entry], engagement="eng-2")
        self.assertEqual(len(other_engagement), len(first))
        changed = har_entry("https://app.example.com/static/app.js", "application/javascript",
                            APP_JS + "\nwindow.onmessage = function(e){ run(e.data) };")
        _, _, after_change = self.run_adapter([changed])
        self.assertIn("postmessage_listener_without_origin_check", {f.evidence["check"] for f in after_change})

    def test_silent_capture_raises_for_the_operator_instead_of_failing_quietly(self):
        env = {k: v for k, v in os.environ.items() if k not in ("REDOPS_CAIDO_URL", "REDOPS_CAIDO_TOKEN")}
        with mock.patch.dict(os.environ, env, clear=True):
            a = AssetAnalyzerAdapter(store_factory=lambda: _NoClose(self.conn, self.root))
            with self.assertRaises(CaptureSilent) as ctx:
                a.execute("example.com", {})
            self.assertEqual(ctx.exception.reason, NOT_CONFIGURED)
            self.assertEqual(a.report.failed, 0)
            name = self.write_har([har_entry("https://other.test/a.js", "application/javascript", "x()")])
            with self.assertRaises(CaptureSilent) as ctx:
                a.execute("app.example.com", {"har_path": name})
            self.assertEqual(ctx.exception.reason, NO_TRAFFIC_FOR_TARGET)
            (self.cap / "bad.har").write_text("not json")
            with self.assertRaises(CaptureSilent) as ctx:
                a.execute("app.example.com", {"har_path": "bad.har"})
            self.assertEqual(ctx.exception.reason, SOURCE_ERROR)

    def test_traffic_without_assets_is_not_silent(self):
        a, raw, findings = self.run_adapter([har_entry("https://app.example.com/api/me", "application/json", "{}")])
        self.assertEqual(findings, [])
        self.assertTrue(any("no JS, CSS or HTML" in w for w in a.report.warnings))

    def test_store_failure_still_reports_findings(self):
        name = self.write_har([har_entry("https://app.example.com/a.js", "application/javascript", APP_JS)])

        def broken():
            raise sqlite3.OperationalError("disk I/O error")
        a = AssetAnalyzerAdapter(store_factory=broken)
        raw = a.capture_stdout(a.execute("app.example.com", {"har_path": name}))
        self.assertTrue(a.produce_findings(a.normalize(a.parse(raw)), "e"))
        self.assertTrue(any("asset store unavailable" in w for w in a.report.warnings))

    def test_passive_and_operator_sources_only(self):
        a = AssetAnalyzerAdapter()
        self.assertFalse(a.requires_network)
        self.assertFalse(a.uses_http_client)
        opts = {"har_path": "/etc/passwd"}
        self.assertTrue(sanitize_options("client_asset_analysis", opts, "SILENT"))
        self.assertNotIn("har_path", opts)


class _NoClose(AssetStore):
    def close(self) -> None:  # the tests share one in-memory index across runs
        pass


class TestRegistration(unittest.TestCase):
    def test_capability_is_passive_and_wired(self):
        cap = CAPABILITY_REGISTRY["client_asset_analysis"]
        self.assertEqual(cap.opsec_min, "SILENT")
        self.assertEqual(set(cap.finding_types), {"exposed_secret", "client_side_vulnerability"})
        self.assertEqual(TOOL_ALIASES["asset_analyzer"], "client_asset_analysis")
        for t in ("domain", "ip", "url"):
            self.assertIn("client_asset_analysis", TARGET_CAPABILITY_MAP[t])
        self.assertNotIn("client_asset_analysis", TARGET_CAPABILITY_MAP["cidr"])

    def test_asset_index_migration(self):
        by_version = {m.version: m for m in MIGRATIONS["kernel"]}
        self.assertEqual(by_version[4].name, "client asset index")
        conn = sqlite3.connect(":memory:")
        by_version[4].apply(conn)
        self.assertIn("k_assets", {r[0] for r in conn.execute("SELECT name FROM sqlite_master")})


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


BIG_JS = ("/* pad */" * 40_000 + f"var k='{AWS_KEY}';").encode()


def node(i, path, ctype, body: bytes):
    return {"id": str(i), "method": "GET", "host": "app.example.com", "port": 443, "path": path,
            "query": "", "isTls": True,
            "raw": b64(f"GET {path} HTTP/1.1\r\nHost: app.example.com\r\n\r\n".encode()),
            "response": {"statusCode": 200, "raw": b64(
                f"HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\n\r\n".encode() + body)}}


class _FakeCaido(BaseHTTPRequestHandler):
    seen: list = []

    def do_POST(self):  # noqa: N802
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).seen.append(payload)
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            self.send_response(401)
            self.end_headers()
            return
        page = {"edges": [{"node": node(1, "/app.js", "application/javascript", BIG_JS)},
                          {"node": node(2, "/logo.png", "image/png", b"\x89PNG")},
                          {"node": node(3, "/api/me", "application/json", b"{}")}],
                "pageInfo": {"hasNextPage": False, "endCursor": None}}
        body = json.dumps({"data": {"requests": page}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class TestCaidoAssets(_StoreCase):
    def setUp(self):
        super().setUp()
        _FakeCaido.seen = []
        self.server = HTTPServer(("127.0.0.1", 0), _FakeCaido)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def test_fetch_assets_keeps_full_bodies_and_filters(self):
        got = CaidoSource(self.url, TOKEN).fetch_assets(
            "example.com", keep=lambda e: classify(e.url, e.resp_header("content-type")) is not None,
            body_limit=5 * 1024 * 1024)
        self.assertEqual([e.url for e in got], ["https://app.example.com/app.js"])
        self.assertEqual(len(got[0].response_body), len(BIG_JS))
        self.assertEqual(_FakeCaido.seen[0]["variables"]["first"], 25)

    def test_caido_without_target_traffic_is_silent(self):
        env = {"REDOPS_CAIDO_URL": self.url, "REDOPS_CAIDO_TOKEN": TOKEN}
        with mock.patch.dict(os.environ, env):
            a = AssetAnalyzerAdapter(store_factory=lambda: _NoClose(self.conn, self.root))
            with self.assertRaises(CaptureSilent) as ctx:
                a.execute("elsewhere.test", {})
        self.assertEqual(ctx.exception.reason, NO_TRAFFIC_FOR_TARGET)

    def test_adapter_reads_caido_and_never_stores_token(self):
        env = {"REDOPS_CAIDO_URL": self.url, "REDOPS_CAIDO_TOKEN": TOKEN}
        with mock.patch.dict(os.environ, env):
            a = AssetAnalyzerAdapter(store_factory=lambda: _NoClose(self.conn, self.root))
            raw = a.capture_stdout(a.execute("example.com", {}))
        findings = a.produce_findings(a.normalize(a.parse(raw)), "e")
        self.assertEqual([f.evidence["secret_type"] for f in findings if f.type == "exposed_secret"],
                         ["aws_access_key"])
        self.assertTrue(all(f.evidence["capture_source"] == "caido" for f in findings))
        everything = raw + json.dumps([f.evidence for f in findings]) + self.all_bytes().decode()
        for secret in (TOKEN, AWS_KEY):
            self.assertNotIn(secret, everything)


if __name__ == "__main__":
    unittest.main()
