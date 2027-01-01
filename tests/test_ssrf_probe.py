from __future__ import annotations

import unittest
from unittest import mock

from redops.adapters.exploitation.ssrf_probe import SsrfProbeAdapter
from redops.core.option_schemas import sanitize_options
from redops.core.scope_aware_http import HttpResponse
from redops.core.task_contract import TaskContractError, validate_llm_options


def _resp(status=200, body=b"<html>ok</html>"):
    return HttpResponse(status=status, headers={}, body=body, url="http://app.example.com/")


class TestSsrfProbeAdapter(unittest.TestCase):
    def execute(self, targets, responses=None):
        a = SsrfProbeAdapter()
        calls = []
        responses = iter(responses) if responses is not None else None

        def fake(method, url, **kw):
            calls.append((method, url, kw))
            if responses is not None:
                return next(responses)
            return _resp()

        with mock.patch.object(SsrfProbeAdapter, "http_request", side_effect=fake):
            a.execute("app.example.com", {"targets": targets})
        raw = a.capture_stdout(None)
        parsed = a.parse(raw)
        a.cleanup()
        return calls, parsed

    def test_no_hit_when_response_has_no_metadata_markers(self):
        calls, parsed = self.execute([
            {"url": "http://app.example.com/fetch", "params": ["url"], "method": "GET"},
        ])
        self.assertEqual(parsed, [])
        # All three cloud-metadata payloads were tried for the one param.
        self.assertEqual(len(calls), 3)

    def test_hit_on_aws_imds_marker_stops_after_first_payload(self):
        calls, parsed = self.execute(
            [{"url": "http://app.example.com/fetch", "params": ["url"], "method": "GET"}],
            responses=[_resp(body=b"ami-id\ninstance-id\n")],
        )
        self.assertEqual(len(calls), 1)  # stopped at the first payload that hit
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["param"], "url")
        self.assertIn("ami-id", parsed[0]["markers_found"])

    def test_hit_on_gcp_metadata_marker(self):
        # Two distinct markers from a genuine GCP metadata listing, neither of
        # which is a substring of the payload URL itself.
        _, parsed = self.execute(
            [{"url": "http://app.example.com/fetch", "params": ["url"], "method": "GET"}],
            responses=[
                _resp(body=b"no markers here"),
                _resp(body=b"no markers here either"),
                _resp(body=b"instance/\nproject/\noslogin/\n"),
            ],
        )
        self.assertEqual(len(parsed), 1)
        self.assertIn("instance/", parsed[0]["markers_found"])
        self.assertIn("oslogin/", parsed[0]["markers_found"])

    def test_no_confirmation_on_single_generic_marker(self):
        # Regression: a single coincidental marker match (e.g. the word "token"
        # showing up in an unrelated error message) must not "confirm" SSRF —
        # real exploitation ties several markers from the same response.
        _, parsed = self.execute(
            [{"url": "http://app.example.com/products", "params": ["id"], "method": "GET"}],
            responses=[
                _resp(body=b"no markers here"),
                _resp(body=b"DB error: unrecognized token: \"OR\""),  # coincidental "token"
                _resp(body=b"no markers here either"),
            ],
        )
        self.assertEqual(parsed, [])

    def test_marker_that_is_a_substring_of_the_payload_itself_is_not_usable(self):
        # Regression: a param that merely reflects its input verbatim (no real
        # server-side fetch) must not "confirm" SSRF just because the payload
        # URL text it echoes back happens to contain a would-be marker.
        _, parsed = self.execute(
            [{"url": "http://app.example.com/search", "params": ["q"], "method": "GET"}],
            responses=[
                _resp(body=b"Results for: http://169.254.169.254/latest/meta-data/"),
                _resp(body=b"Results for: http://169.254.169.254/latest/meta-data/iam/security-credentials/"),
                _resp(body=b"Results for: http://metadata.google.internal/computeMetadata/v1/"),
            ],
        )
        self.assertEqual(parsed, [])

    def test_skips_targets_missing_url_or_params(self):
        calls, parsed = self.execute([
            {"url": "", "params": ["url"]},
            {"url": "http://app.example.com/fetch", "params": []},
        ])
        self.assertEqual(calls, [])
        self.assertEqual(parsed, [])

    def test_multiple_params_are_each_probed(self):
        calls, _ = self.execute([
            {"url": "http://app.example.com/fetch", "params": ["a", "b"], "method": "GET"},
        ])
        self.assertEqual(len(calls), 6)  # 2 params x 3 payloads, no hits

    def test_post_method_sends_form_encoded_body(self):
        calls, _ = self.execute([
            {"url": "http://app.example.com/fetch", "params": ["url"], "method": "POST"},
        ])
        self.assertTrue(all(c[0] == "POST" for c in calls))
        self.assertIn(b"url=", calls[0][2]["body"])

    def test_normalize_and_produce_findings(self):
        a = SsrfProbeAdapter()
        normalized = a.normalize([{
            "url": "http://app.example.com/fetch", "param": "url",
            "payload": "http://169.254.169.254/latest/meta-data/",
            "markers_found": ["ami-id"], "status": 200,
        }])
        findings = a.produce_findings(normalized, "eng-1")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "critical")
        self.assertEqual(findings[0].cvss_score, 9.1)
        self.assertIn("url", findings[0].description)


class TestSsrfExploitationOptionContract(unittest.TestCase):
    def test_llm_cannot_set_authority_keys(self):
        with self.assertRaises(TaskContractError):
            validate_llm_options("ssrf_exploitation", {"scope": "override"})

    def test_llm_can_set_targets(self):
        clean = validate_llm_options("ssrf_exploitation", {
            "targets": [{"url": "http://app.example.com/fetch", "params": ["url"], "method": "GET"}],
        })
        self.assertEqual(clean["targets"][0]["params"], ["url"])

    def test_sanitize_options_drops_non_http_target_urls(self):
        options = {"targets": [
            {"url": "http://ok.example.com/x", "params": ["u"]},
            {"url": "file:///etc/passwd", "params": ["u"]},
        ]}
        notes = sanitize_options("ssrf_exploitation", options, "NORMAL")
        self.assertEqual(len(options["targets"]), 1)
        self.assertTrue(any("dropped" in n for n in notes))


if __name__ == "__main__":
    unittest.main()
