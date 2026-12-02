"""Passive IDOR, access-control and SSRF analysis: endpoint model, identities, checks,
incremental state. No test sends a request to a target; Caido is a local fake."""
from __future__ import annotations

import base64
import json
import os
import pathlib
import sqlite3
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.adapters.scanning.traffic_analyzer import TrafficAnalyzerAdapter
from redops.core.endpoint_model import (
    ANONYMOUS, EndpointModel, IdentityError, IdentityMap, TrafficStateStore, exchange_id,
    identity_file_path, load_identities, normalize_path, value_shape,
)
from redops.core.operator_input import NO_NEW_TRAFFIC, CaptureSilent
from redops.core.traffic_analysis import Exchange
from redops.core.traffic_checks_access import exchange_checks, model_checks
from redops.core.traffic_sources import CaidoSource
from redops.persistence import MIGRATIONS, migrate

TOKEN_A = "tok-user-a-0123456789abcdef"
TOKEN_B = "tok-user-b-0123456789abcdef"
TOKEN_ADMIN = "tok-admin-0123456789abcdef"
HOST = "app.example.com"
SALT = b"s" * 16


def ex(path="/", status=200, method="GET", token=None, cookie=None, body="", req_body="",
       req=(), resp=(), host=HOST, scheme="https", query=""):
    headers = list(req)
    if token:
        headers.append(("Authorization", f"Bearer {token}"))
    if cookie:
        headers.append(("Cookie", cookie))
    return Exchange(method=method, url=f"{scheme}://{host}{path}{query}", status=status,
                    request_headers=headers, response_headers=list(resp),
                    request_body=req_body, response_body=body)


def identities(**named):
    ids = IdentityMap(SALT)
    from redops.core.endpoint_model import Identity
    for name, (role, token) in named.items():
        ids.add(Identity(name, role), token)
    return ids


def model_for(exchanges, ids=None):
    model = EndpointModel("eng", ids or IdentityMap(SALT))
    for e in exchanges:
        model.observe(e)
    return model


def checks_of(findings):
    return {f["check"] for _, f in findings}


def run_model(exchanges, ids=None):
    return list(model_checks(model_for(exchanges, ids), HOST))


def run_exchange(e, ids=None, strict=frozenset()):
    ids = ids or IdentityMap(SALT)
    return list(exchange_checks(e, ids.resolve(e), HOST, set(strict)))


TWO_USERS = dict(userA=("user", TOKEN_A), userB=("user", TOKEN_B), admin=("admin", TOKEN_ADMIN))


class TestShapesAndPaths(unittest.TestCase):
    def test_value_shapes(self):
        cases = {"123": "numeric", "550e8400-e29b-41d4-a716-446655440000": "uuid", "true": "boolean",
                 "https://x.test/a": "url", "gopher://127.0.0.1:25/": "url", "a@b.example": "email",
                 "10.0.0.1": "ip", "": "empty", "hello": "text", "metadata.google.internal": "hostname"}
        for value, shape in cases.items():
            self.assertEqual(value_shape(value), shape, value)

    def test_path_normalization(self):
        t, ids = normalize_path("/api/users/123/orders/550e8400-e29b-41d4-a716-446655440000")
        self.assertEqual(t, "/api/users/{id}/orders/{uuid}")
        self.assertEqual([(n, s) for n, s, _ in ids], [("users", "numeric"), ("orders", "uuid")])
        self.assertEqual(normalize_path("/")[0], "/")
        self.assertEqual(normalize_path("/static/app.js")[0], "/static/app.js")


class TestModelAndSecrets(unittest.TestCase):
    def test_model_stores_shapes_and_hashes_not_values(self):
        ids = identities(**TWO_USERS)
        model = model_for([ex("/users/4242", token=TOKEN_A, query="?email=x@y.example"),
                           ex("/users/4242", token=TOKEN_B)], ids)
        ep = model.endpoints[f"GET {HOST}/users/{{id}}"]
        blob = ep.to_json()
        for secret in ("4242", TOKEN_A, TOKEN_B, "x@y.example"):
            self.assertNotIn(secret, blob)
        self.assertEqual(set(ep.callers), {"userA", "userB"})
        self.assertIn("path:users", blob)
        self.assertEqual(ep.params["query:email"]["shapes"], ["email"])

    def test_bounds(self):
        model = model_for([ex(f"/p{i}/x") for i in range(10)])
        self.assertEqual(len(model.endpoints), 10)
        with mock.patch("redops.core.endpoint_model.MAX_ENDPOINTS", 3):
            full = model_for([ex(f"/p{i}/x") for i in range(10)])
        self.assertEqual(len(full.endpoints), 3)


class TestIdentities(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.dir, ignore_errors=True))
        p = mock.patch.dict(os.environ, {"REDOPS_CAPTURE_DIR": str(self.dir)})
        p.start()
        self.addCleanup(p.stop)

    def write(self, data, name="identities.json"):
        (self.dir / name).write_text(json.dumps(data))

    def test_load_and_resolve_by_hash(self):
        self.write({"identities": [
            {"name": "userA", "bearer": TOKEN_A},
            {"name": "userB", "role": "user", "cookie": "sessionid=abc123"},
            {"name": "admin", "role": "admin", "api_key": "X-Api-Key: k-1"}]})
        ids = load_identities(SALT, identity_file_path())
        self.assertEqual([i.name for i in ids.labelled], ["admin", "userA", "userB"])
        self.assertEqual(ids.resolve(ex(token=TOKEN_A)).identity.name, "userA")
        self.assertEqual(ids.resolve(ex(cookie="theme=1; sessionid=abc123")).identity.name, "userB")
        self.assertEqual(ids.resolve(ex(req=[("X-API-Key", "k-1")])).identity.role, "admin")
        self.assertEqual(ids.resolve(ex()).identity.name, ANONYMOUS)
        stranger = ids.resolve(ex(token="someone-else-0123456789")).identity
        self.assertFalse(stranger.labelled)
        self.assertTrue(stranger.name.startswith("cred:"))
        self.assertNotIn("someone-else", stranger.name)
        self.assertNotIn(TOKEN_A, json.dumps([i.name for i in ids.by_hash.values()] + list(ids.by_hash)))

    def test_missing_default_file_is_fine_and_explicit_missing_is_an_error(self):
        self.assertIsNone(identity_file_path())
        with self.assertRaises(IdentityError):
            identity_file_path("nope.json")

    def test_confined_to_capture_dir(self):
        outside = pathlib.Path(tempfile.mkdtemp()) / "ids.json"
        outside.write_text("{}")
        with self.assertRaises(IdentityError):
            identity_file_path(str(outside))

    def test_bad_files(self):
        for data in ({"identities": [{"name": "a b", "bearer": "x"}]},
                     {"identities": [{"name": "a"}]},
                     {"identities": [{"name": "a", "role": "root", "bearer": "x"}]},
                     {"nope": 1}):
            self.write(data)
            with self.assertRaises(IdentityError):
                load_identities(SALT, identity_file_path())


class TestIdor(unittest.TestCase):
    def test_two_named_identities_read_same_object_is_high(self):
        ids = identities(**TWO_USERS)
        found = run_model([ex("/api/orders/77", token=TOKEN_A, body="{}"),
                           ex("/api/orders/77", token=TOKEN_B, body="{}")], ids)
        f = [x for _, x in found if x["check"] == "idor_cross_identity"]
        self.assertEqual(len(f), 1)
        self.assertEqual((f[0]["finding_type"], f[0]["confidence"]), ("idor_candidate", "HIGH"))
        self.assertEqual(f[0]["identities"], ["userA", "userB"])
        self.assertTrue(f[0]["needs_confirmation"])
        self.assertNotIn("77", json.dumps(f[0]).replace("/api/orders/{id}", ""))

    def test_different_bodies_lower_confidence(self):
        ids = identities(**TWO_USERS)
        f = [x for _, x in run_model([ex("/o/7", token=TOKEN_A, body="aaa"),
                                      ex("/o/7", token=TOKEN_B, body="bbb")], ids)
             if x["check"] == "idor_cross_identity"]
        self.assertEqual(f[0]["confidence"], "MEDIUM")

    def test_admin_reading_a_users_object_is_expected(self):
        ids = identities(**TWO_USERS)
        found = run_model([ex("/o/7", token=TOKEN_A), ex("/o/7", token=TOKEN_ADMIN)], ids)
        self.assertNotIn("idor_cross_identity", checks_of(found))

    def test_single_identity_degrades_to_low_confidence_candidate(self):
        # Two different unlabelled credentials, no identities file.
        found = run_model([ex("/o/7", token="cred-one-0123456789ab"), ex("/o/7", token="cred-two-0123456789ab")])
        f = [x for _, x in found if x["check"] == "idor_cross_identity"]
        self.assertEqual((len(f), f[0]["confidence"]), (1, "LOW"))
        self.assertIn("identities file", f[0]["description"])

    def test_different_objects_for_different_identities_is_clean(self):
        ids = identities(**TWO_USERS)
        found = run_model([ex("/o/7", token=TOKEN_A), ex("/o/8", token=TOKEN_B)], ids)
        self.assertEqual(checks_of(found) & {"idor_cross_identity"}, set())

    def test_enumeration_by_one_identity(self):
        ids = identities(**TWO_USERS)
        exs = [ex(f"/api/users/{i}", token=TOKEN_A) for i in range(100, 106)]
        f = [x for _, x in run_model(exs, ids) if x["check"] == "idor_object_enumeration"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["distinct_objects"], 6)
        self.assertEqual(f[0]["confidence"], "LOW")
        few = run_model([ex(f"/api/users/{i}", token=TOKEN_A) for i in range(3)], ids)
        self.assertNotIn("idor_object_enumeration", checks_of(few))

    def test_object_id_in_query_and_json(self):
        ids = identities(**TWO_USERS)
        exs = [ex("/api/doc", token=TOKEN_A, query="?doc_id=991"),
               ex("/api/doc", token=TOKEN_B, query="?doc_id=991")]
        self.assertIn("idor_cross_identity", checks_of(run_model(exs, ids)))
        body = json.dumps({"user_id": 5})
        exs = [ex("/api/x", method="POST", token=TOKEN_A, req_body=body,
                  req=[("Content-Type", "application/json")]),
               ex("/api/x", method="POST", token=TOKEN_B, req_body=body,
                  req=[("Content-Type", "application/json")])]
        self.assertIn("idor_cross_identity", checks_of(run_model(exs, ids)))


class TestAccessControl(unittest.TestCase):
    def test_unauthenticated_2xx_where_others_get_denied(self):
        ids = identities(**TWO_USERS)
        found = run_model([ex("/api/export", token=TOKEN_A), ex("/api/export", status=403, token=TOKEN_B),
                           ex("/api/export")], ids)
        f = [x for _, x in found if x["check"] == "unauthenticated_access"]
        self.assertEqual((len(f), f[0]["finding_type"], f[0]["severity"]), (1, "access_control_issue", "high"))

    def test_anonymous_2xx_alone_is_not_reported(self):
        self.assertEqual(run_model([ex("/api/public"), ex("/api/public")]), [])

    def test_admin_route_for_low_privilege_identity(self):
        ids = identities(**TWO_USERS)
        found = run_model([ex("/admin/users", token=TOKEN_A), ex("/admin/users", token=TOKEN_ADMIN)], ids)
        f = [x for _, x in found if x["check"] == "admin_route_low_privilege"]
        self.assertEqual([x["identities"] for x in f], [["userA"]])

    def test_admin_route_without_credentials(self):
        f = [x for _, x in run_model([ex("/internal/metrics", body="{}", resp=[("Content-Type", "application/json")])])
             if x["check"] == "admin_route_unauthenticated"]
        self.assertEqual((len(f), f[0]["severity"]), (1, "high"))
        html = [x for _, x in run_model([ex("/admin/login", resp=[("Content-Type", "text/html")])])
                if x["check"] == "admin_route_unauthenticated"]
        self.assertEqual((html[0]["severity"], html[0]["confidence"]), ("medium", "LOW"))

    def test_admin_route_denied_is_clean(self):
        self.assertEqual(run_model([ex("/admin/users", status=403)]), [])

    def test_same_role_divergence(self):
        ids = identities(**TWO_USERS)
        found = run_model([ex("/api/report", token=TOKEN_A), ex("/api/report", status=403, token=TOKEN_B)], ids)
        self.assertIn("inconsistent_authorization", checks_of(found))

    def test_method_override_and_mass_assignment(self):
        f = run_exchange(ex("/api/u", method="POST", req=[("X-HTTP-Method-Override", "DELETE")]))
        self.assertIn("method_override_header", checks_of(f))
        body = json.dumps({"name": "x", "isAdmin": True, "profile": {"role": "root"}})
        f = [x for _, x in run_exchange(ex("/api/u", method="POST", req_body=body,
                                          req=[("Content-Type", "application/json")]))
             if x["check"] == "role_field_in_request"]
        self.assertEqual(sorted(f[0]["fields"]), ["isAdmin", "profile.role"])
        self.assertNotIn("root", json.dumps(f[0]))
        self.assertNotIn("role_field_in_request", checks_of(run_exchange(ex("/api/u", req_body=body))))  # GET


class TestSsrfAndRedirect(unittest.TestCase):
    def ssrf(self, query, **kw):
        return [x for _, x in run_exchange(ex("/fetch", query=query, **kw)) if x["check"] == "ssrf_parameter"]

    def test_metadata_internal_and_scheme_values(self):
        meta = self.ssrf("?url=http://169.254.169.254/latest/meta-data/")
        self.assertEqual((meta[0]["host_class"], meta[0]["severity"], meta[0]["finding_type"]),
                         ("metadata", "high", "ssrf_candidate"))
        self.assertEqual(self.ssrf("?target=http://127.0.0.1:8080/")[0]["host_class"], "internal")
        self.assertEqual(self.ssrf("?src=file:///etc/passwd")[0]["host_class"], "dangerous_scheme")
        self.assertEqual(self.ssrf("?callback=gopher://10.0.0.5:6379/_x")[0]["severity"], "high")

    def test_external_and_named_only(self):
        self.assertEqual(self.ssrf("?webhook=https://hooks.other.test/x")[0]["confidence"], "LOW")
        self.assertEqual(self.ssrf("?id=5&page=2&q=hello"), [])
        self.assertEqual(self.ssrf("?name=report.pdf"), [])  # hostname-shaped but not an SSRF name
        self.assertEqual(self.ssrf("?next=/dashboard"), [])

    def test_value_never_in_evidence(self):
        f = self.ssrf("?url=http://169.254.169.254/latest/meta-data/iam-secret")
        self.assertNotIn("iam-secret", json.dumps(f))
        self.assertNotIn("169.254", json.dumps(f))

    def test_json_body_parameter(self):
        body = json.dumps({"image_url": "http://localhost:9200/_cat"})
        f = [x for _, x in run_exchange(ex("/import", method="POST", req_body=body,
                                          req=[("Content-Type", "application/json")]))
             if x["check"] == "ssrf_parameter"]
        self.assertEqual((f[0]["location"], f[0]["host_class"]), ("json", "internal"))

    def test_open_redirect(self):
        e = ex("/go", status=302, query="?next=https://evil.test/x", resp=[("Location", "https://evil.test/x")])
        self.assertIn("open_redirect", checks_of(run_exchange(e)))
        same = ex("/go", status=302, query="?next=/home", resp=[("Location", "/home")])
        self.assertNotIn("open_redirect", checks_of(run_exchange(same)))


class TestTokensAndHeaders(unittest.TestCase):
    @staticmethod
    def jwt(header, payload):
        def seg(d):
            return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
        return f"{seg(header)}.{seg(payload)}.sig"

    def test_jwt_none_and_no_expiry_masked(self):
        tok = self.jwt({"alg": "none"}, {"sub": "1"})
        f = run_exchange(ex("/api/me", token=tok))
        self.assertEqual(checks_of(f), {"jwt_alg_none", "jwt_without_expiry"})
        self.assertNotIn(tok, json.dumps([x for _, x in f]))
        ok = self.jwt({"alg": "HS256"}, {"sub": "1", "exp": 1})
        self.assertEqual(run_exchange(ex("/api/me", token=ok)), [])

    def test_csrf(self):
        post = ex("/settings", method="POST", cookie="sessionid=abc", req_body="a=1",
                  req=[("Content-Type", "application/x-www-form-urlencoded")])
        self.assertIn("missing_csrf_protection", checks_of(run_exchange(post)))
        self.assertNotIn("missing_csrf_protection",
                         checks_of(run_exchange(ex("/s", method="POST", cookie="sessionid=abc", req_body="csrf_token=x&a=1",
                                                   req=[("Content-Type", "application/x-www-form-urlencoded")]))))
        self.assertNotIn("missing_csrf_protection", checks_of(run_exchange(post, strict={"sessionid"})))
        self.assertNotIn("missing_csrf_protection",
                         checks_of(run_exchange(ex("/s", method="POST", token=TOKEN_A, req_body="a=1"))))

    def test_graphql_introspection_and_forwarded_host(self):
        e = ex("/graphql", method="POST", req_body='{"query":"{__schema{queryType{name}}}"}',
               body='{"data":{"__schema":{"queryType":{"name":"Q"}}}}')
        self.assertIn("graphql_introspection_enabled", checks_of(run_exchange(e)))
        e = ex("/reset", status=302, req=[("X-Forwarded-Host", "evil.test")],
               resp=[("Location", "https://evil.test/reset?t=1")])
        self.assertIn("forwarded_host_reflected", checks_of(run_exchange(e)))


# ── incremental state, adapter ───────────────────────────────────────────────

def har_file(entries):
    return {"log": {"entries": [
        {"request": {"method": m, "url": u, "headers": [{"name": k, "value": v} for k, v in rh],
                     "postData": {"text": b}},
         "response": {"status": st, "headers": [], "content": {"text": body}}}
        for m, u, st, rh, b, body in entries]}}


class _Env(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.dir, ignore_errors=True))
        p = mock.patch.dict(os.environ, {"REDOPS_CAPTURE_DIR": str(self.dir)})
        p.start()
        self.addCleanup(p.stop)
        self.db = str(self.dir / "state.db")

    def adapter(self, **kw):
        kw.setdefault("silence_threshold_s", 0.3)
        kw.setdefault("poll_interval_s", 0.05)
        kw.setdefault("watch_s", 1)
        a = TrafficAnalyzerAdapter(
            state_factory=lambda: TrafficStateStore(
                sqlite3.connect(self.db, isolation_level=None, check_same_thread=False)), **kw)
        a.engagement_id = "eng-1"
        return a

    def run_adapter(self, a, options, target=HOST):
        proc = a.execute(target, options)
        findings = a.produce_findings(a.normalize(a.parse(a.capture_stdout(proc))), "eng-1")
        a.cleanup()
        return findings

    def write(self, name, data):
        (self.dir / name).write_text(json.dumps(data))


class TestIncremental(_Env):
    def test_second_import_of_same_har_is_silent_and_new_requests_not_duplicated(self):
        base = [("GET", f"https://{HOST}/api/orders/{i}", 200, [("Authorization", f"Bearer {TOKEN_A}")], "", "{}")
                for i in range(100, 106)]
        self.write("a.har", har_file(base))
        first = self.run_adapter(self.adapter(), {"har_path": "a.har"})
        self.assertIn("idor_object_enumeration", {f.evidence["check"] for f in first})
        with self.assertRaises(CaptureSilent) as ctx:
            self.adapter().execute(HOST, {"har_path": "a.har"})
        self.assertEqual(ctx.exception.reason, NO_NEW_TRAFFIC)
        # More traffic: the model is cumulative, but the old finding is not reported again.
        more = base + [("GET", f"https://{HOST}/api/orders/{i}", 200,
                        [("Authorization", f"Bearer {TOKEN_A}")], "", "{}") for i in range(106, 110)]
        self.write("b.har", har_file(more))
        second = self.run_adapter(self.adapter(), {"har_path": "b.har"})
        self.assertEqual([f for f in second if f.evidence["check"] == "idor_object_enumeration"], [])

    def test_model_is_cumulative_across_runs_and_survives_restart(self):
        self.write("ids.json", {"identities": [{"name": "userA", "bearer": TOKEN_A},
                                               {"name": "userB", "bearer": TOKEN_B}]})
        mk = lambda tok: [("GET", f"https://{HOST}/api/orders/7", 200, [("Authorization", f"Bearer {tok}")], "", "{}")]  # noqa: E731
        self.write("a.har", har_file(mk(TOKEN_A)))
        self.write("b.har", har_file(mk(TOKEN_B)))
        with mock.patch.dict(os.environ, {"REDOPS_TRAFFIC_IDENTITIES": "ids.json"}):
            one = self.run_adapter(self.adapter(), {"har_path": "a.har"})
            two = self.run_adapter(self.adapter(), {"har_path": "b.har"})  # a fresh adapter: a restart
        self.assertNotIn("idor_cross_identity", {f.evidence["check"] for f in one})
        idor = [f for f in two if f.evidence["check"] == "idor_cross_identity"]
        self.assertEqual((len(idor), idor[0].type, idor[0].evidence["confidence"]), (1, "idor_candidate", "HIGH"))

    def test_findings_are_typed_and_allowed_by_the_capability(self):
        from redops.core.capability_registry import get_capability
        self.write("a.har", har_file([("GET", f"https://{HOST}/f?url=http://169.254.169.254/", 200, [], "", "")]))
        findings = self.run_adapter(self.adapter(), {"har_path": "a.har"})
        allowed = get_capability("http_traffic_analysis").finding_types
        self.assertTrue(findings and all(f.type in allowed for f in findings))
        self.assertIn("ssrf_candidate", {f.type for f in findings})
        self.assertTrue(all("candidate" in f.title or f.type == "web_vulnerability" for f in findings))

    def test_no_secret_or_value_reaches_findings_or_database(self):
        secret_id = "918273645"
        self.write("ids.json", {"identities": [{"name": "userA", "bearer": TOKEN_A}]})
        self.write("a.har", har_file([
            ("GET", f"https://{HOST}/api/users/{secret_id}?url=http://10.1.2.3/admin-secret", 200,
             [("Authorization", f"Bearer {TOKEN_A}")], "", "{}")]))
        with mock.patch.dict(os.environ, {"REDOPS_TRAFFIC_IDENTITIES": "ids.json"}):
            findings = self.run_adapter(self.adapter(), {"har_path": "a.har"})
        dump = json.dumps([f.evidence for f in findings])
        raw_db = b"".join(r[0].encode() if isinstance(r[0], str) else b"" for r in
                          sqlite3.connect(self.db).execute(
                              "SELECT data FROM k_endpoints UNION ALL SELECT finding_key FROM k_traffic_reported"
                              " UNION ALL SELECT exchange_id FROM k_traffic_seen UNION ALL SELECT salt FROM k_traffic_state"))
        for secret in (TOKEN_A, secret_id, "10.1.2.3", "admin-secret"):
            self.assertNotIn(secret, dump)
            self.assertNotIn(secret.encode(), raw_db)

    def test_out_of_target_traffic_is_not_modelled(self):
        self.write("a.har", har_file([
            ("GET", "https://other.test/api/orders/1?url=http://169.254.169.254/", 200, [], "", ""),
            ("GET", f"https://{HOST}/", 200, [], "", "")]))
        a = self.adapter()
        findings = self.run_adapter(a, {"har_path": "a.har"})
        self.assertTrue(all("other.test" not in f.target for f in findings))
        rows = sqlite3.connect(self.db).execute("SELECT host FROM k_endpoints").fetchall()
        self.assertEqual({r[0] for r in rows}, {HOST})

    def test_bad_identities_file_degrades_with_a_warning(self):
        (self.dir / "identities.json").write_text("{not json")
        self.write("a.har", har_file([("GET", f"https://{HOST}/", 200, [], "", "")]))
        a = self.adapter()
        a.execute(HOST, {"har_path": "a.har"})
        self.assertTrue(any("identities file ignored" in w for w in a.report.warnings))

    def test_adapter_is_passive(self):
        self.assertFalse(TrafficAnalyzerAdapter.requires_network)
        self.assertFalse(TrafficAnalyzerAdapter.uses_http_client)
        self.assertIsNone(TrafficAnalyzerAdapter().http_client)

    def test_exchange_id_is_stable_and_distinguishes_requests(self):
        a, b = ex("/x", token=TOKEN_A), ex("/x", token=TOKEN_B)
        self.assertEqual(exchange_id(a), exchange_id(ex("/x", token=TOKEN_A)))
        self.assertNotEqual(exchange_id(a), exchange_id(b))
        a.source_id = "42"
        self.assertEqual(exchange_id(a), "id:42")


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _node(i: int, path: str, token: str) -> dict:
    return {"id": str(i), "method": "GET", "host": HOST, "port": 443, "path": path, "query": "", "isTls": True,
            "raw": _b64(f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\nAuthorization: Bearer {token}\r\n\r\n"),
            "response": {"statusCode": 200, "raw": _b64("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}")}}


class _FakeCaido(BaseHTTPRequestHandler):
    nodes: list = []
    afters: list = []

    def do_POST(self):  # noqa: N802
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        after = payload["variables"].get("after")
        type(self).afters.append(after)
        start = int(after) if after else 0
        chunk = type(self).nodes[start:start + 100]
        end = start + len(chunk)
        page = {"edges": [{"node": n} for n in chunk],
                "pageInfo": {"hasNextPage": False, "endCursor": str(end) if chunk else after}}
        body = json.dumps({"data": {"requests": page}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class TestCaidoCursor(_Env):
    def setUp(self):
        super().setUp()
        _FakeCaido.nodes = [_node(i, f"/api/orders/{100 + i}", TOKEN_A) for i in range(6)]
        _FakeCaido.afters = []
        self.server = HTTPServer(("127.0.0.1", 0), _FakeCaido)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        env = mock.patch.dict(os.environ, {"REDOPS_CAIDO_URL": f"http://127.0.0.1:{self.server.server_port}",
                                           "REDOPS_CAIDO_TOKEN": "caido-secret-token"})
        env.start()
        self.addCleanup(env.stop)

    def test_fetch_since_returns_cursor_and_ids(self):
        src = CaidoSource.from_env()
        got, cursor = src.fetch_since(HOST, None)
        self.assertEqual((len(got), cursor), (6, "6"))
        self.assertEqual(got[0].source_id, "0")
        again, cursor2 = src.fetch_since(HOST, cursor)
        self.assertEqual((again, cursor2), ([], "6"))

    def test_cursor_is_saved_and_only_new_requests_are_read(self):
        first = self.run_adapter(self.adapter(), {})
        self.assertIn("idor_object_enumeration", {f.evidence["check"] for f in first})
        self.assertEqual(sqlite3.connect(self.db).execute("SELECT caido_cursor FROM k_traffic_state").fetchone()[0], "6")
        _FakeCaido.afters = []
        with self.assertRaises(CaptureSilent) as ctx:
            self.adapter().execute(HOST, {})
        self.assertEqual(ctx.exception.reason, NO_NEW_TRAFFIC)
        self.assertEqual(set(_FakeCaido.afters), {"6"})  # resumed from the saved cursor, not from 0
        self.assertNotIn("caido-secret-token", ctx.exception.detail)

    def test_traffic_arriving_while_watching_is_analyzed(self):
        _FakeCaido.nodes = _FakeCaido.nodes[:1]

        def add_more():
            _FakeCaido.nodes += [_node(i, f"/api/orders/{100 + i}", TOKEN_A) for i in range(1, 7)]
        threading.Timer(0.2, add_more).start()
        a = self.adapter(silence_threshold_s=0.5, watch_s=3)
        findings = self.run_adapter(a, {})
        self.assertIn("idor_object_enumeration", {f.evidence["check"] for f in findings})

    def test_cursor_rejected_by_caido_is_retried_from_the_start(self):
        a = self.adapter()
        self.run_adapter(a, {})
        calls = []
        real = CaidoSource.fetch_since

        def flaky(self_, host, cursor, **kw):
            calls.append(cursor)
            if cursor == "6" and calls.count("6") == 1:
                from redops.core.traffic_sources import TrafficSourceError
                raise TrafficSourceError("Caido GraphQL error: bad cursor")
            return real(self_, host, cursor, **kw)
        with mock.patch.object(CaidoSource, "fetch_since", flaky):
            with self.assertRaises(CaptureSilent) as ctx:
                self.adapter().execute(HOST, {})
        self.assertEqual(calls[:2], ["6", None])
        self.assertEqual(ctx.exception.reason, NO_NEW_TRAFFIC)  # everything re-read was already seen


class TestMigration(unittest.TestCase):
    def test_kernel_v5_creates_the_tables_and_is_idempotent(self):
        conn = sqlite3.connect(":memory:", isolation_level=None)
        self.assertEqual(migrate(conn, "kernel")[-1], 5)
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({"k_traffic_state", "k_traffic_seen", "k_traffic_reported", "k_endpoints"} <= names)
        self.assertEqual(migrate(conn, "kernel"), [])
        self.assertEqual({m.version: m.name for m in MIGRATIONS["kernel"]}[5], "traffic state and endpoint model")

    def test_state_store_commit_is_atomic(self):
        store = TrafficStateStore.in_memory()
        store.salt("e")
        model = model_for([ex("/a/1")])
        with mock.patch.object(store, "_conn", wraps=store._conn):
            store.commit("e", model=model, seen=["id:1"], cursor="9", reported=["k1"])
        self.assertEqual(store.cursor("e"), "9")
        self.assertEqual(store.seen("e", ["id:1", "id:2"]), {"id:1"})
        self.assertEqual(store.reported("e", ["k1", "k2"]), {"k1"})
        self.assertEqual(len(store.load_model("e", IdentityMap(SALT)).endpoints), 1)
        store.delete_engagement("e")
        self.assertEqual(store.seen_count("e"), 0)


if __name__ == "__main__":
    unittest.main()
