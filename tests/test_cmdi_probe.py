from __future__ import annotations

import unittest
from unittest import mock

from redops.adapters.exploitation.cmdi_probe import CmdiProbeAdapter
from redops.core.option_schemas import sanitize_options
from redops.core.scope_aware_http import HttpResponse
from redops.core.task_contract import TaskContractError, validate_llm_options


def _resp(body=b"<html>ok</html>"):
    return HttpResponse(status=200, headers={}, body=body, url="http://app.example.com/")


class TestCmdiProbeAdapterReflection(unittest.TestCase):
    def execute(self, targets, bodies):
        """bodies: list of response bodies returned in call order (one per http_request call)."""
        a = CmdiProbeAdapter()
        calls = []
        bodies_iter = iter(bodies)

        def fake(method, url, **kw):
            calls.append((method, url, kw))
            try:
                body = next(bodies_iter)
            except StopIteration:
                body = b"<html>ok</html>"
            return _resp(body=body)

        with mock.patch.object(CmdiProbeAdapter, "http_request", side_effect=fake):
            a.execute("app.example.com", {"targets": targets})
        raw = a.capture_stdout(None)
        parsed = a.parse(raw)
        a.cleanup()
        return calls, parsed

    def test_no_hit_when_marker_never_reflected_and_no_delay(self):
        with mock.patch("redops.adapters.exploitation.cmdi_probe.time.monotonic", side_effect=iter([0.0] * 20)):
            calls, parsed = self.execute(
                [{"url": "http://app.example.com/run", "params": ["cmd"], "method": "GET"}],
                bodies=[b"no marker here"] * 20,
            )
        self.assertEqual(parsed, [])
        # 5 marker templates + 1 baseline + 5 timing templates = 11 requests for the one param.
        self.assertEqual(len(calls), 11)

    def test_marker_reflection_confirms_and_stops_early(self):
        def fake(method, url, **kw):
            # The marker is embedded in the query string; echo it straight back.
            import urllib.parse
            qs = urllib.parse.urlparse(url).query
            return _resp(body=qs.encode())

        a = CmdiProbeAdapter()
        with mock.patch.object(CmdiProbeAdapter, "http_request", side_effect=fake):
            a.execute("app.example.com", {
                "targets": [{"url": "http://app.example.com/run", "params": ["cmd"], "method": "GET"}],
            })
        parsed = a.parse(a.capture_stdout(None))
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["param"], "cmd")
        self.assertEqual(parsed[0]["method"], "reflection")

    def test_plain_reflection_of_the_whole_payload_does_not_confirm(self):
        # Regression: an endpoint that just reflects its input verbatim (an XSS
        # sink, an error page echoing the raw value, ...) — no shell ever
        # involved — "contains" the marker too, since the marker is literally
        # part of the payload text the app echoes back unmodified. That must
        # not be mistaken for command execution.
        def fake(method, url, **kw):
            import urllib.parse
            qs = urllib.parse.urlparse(url).query
            # Reflect the raw (decoded) param value, the way an f-string sink
            # like f"<h2>{q}</h2>" would — not the still-encoded query string.
            raw_value = urllib.parse.parse_qs(qs).get("cmd", [""])[0]
            return _resp(body=f"<h2>Results for: {raw_value}</h2>".encode())

        a = CmdiProbeAdapter()
        with mock.patch.object(CmdiProbeAdapter, "http_request", side_effect=fake):
            with mock.patch("redops.adapters.exploitation.cmdi_probe.time.monotonic", side_effect=iter([0.0] * 20)):
                a.execute("app.example.com", {
                    "targets": [{"url": "http://app.example.com/search", "params": ["cmd"], "method": "GET"}],
                })
        parsed = a.parse(a.capture_stdout(None))
        self.assertEqual(parsed, [])

    def test_url_fragment_stripping_does_not_look_like_execution(self):
        # Regression: an endpoint that tries (and fails) to treat the payload
        # as a URL can have its own "#" trimmed by URL-parsing error handling,
        # with nothing ever reaching a shell. That coincidental, unrelated
        # stripping of one character must not be mistaken for a shell having
        # consumed the separator syntax around the marker.
        def fake(method, url, **kw):
            import urllib.parse
            qs = urllib.parse.urlparse(url).query
            raw_value = urllib.parse.parse_qs(qs).get("url", [""])[0]
            # Mirrors urllib's own error repr, which keeps the leading ";" but
            # loses a trailing "#" (a URL fragment marker) along the way.
            trimmed = raw_value[:-1] if raw_value.endswith("#") else raw_value
            return _resp(body=f"fetch error: unknown url type: '{trimmed}'".encode())

        a = CmdiProbeAdapter()
        with mock.patch.object(CmdiProbeAdapter, "http_request", side_effect=fake):
            with mock.patch("redops.adapters.exploitation.cmdi_probe.time.monotonic", side_effect=iter([0.0] * 20)):
                a.execute("app.example.com", {
                    "targets": [{"url": "http://app.example.com/fetch", "params": ["url"], "method": "GET"}],
                })
        parsed = a.parse(a.capture_stdout(None))
        self.assertEqual(parsed, [])

    def test_skips_targets_missing_url_or_params(self):
        with mock.patch.object(CmdiProbeAdapter, "http_request") as fake:
            a = CmdiProbeAdapter()
            a.execute("app.example.com", {"targets": [
                {"url": "", "params": ["cmd"]},
                {"url": "http://app.example.com/run", "params": []},
            ]})
            fake.assert_not_called()
        self.assertEqual(a.parse(a.capture_stdout(None)), [])

    def test_post_method_sends_form_encoded_body(self):
        calls = []

        def fake(method, url, **kw):
            calls.append((method, kw.get("body")))
            return _resp()

        a = CmdiProbeAdapter()
        with mock.patch.object(CmdiProbeAdapter, "http_request", side_effect=fake):
            with mock.patch("redops.adapters.exploitation.cmdi_probe.time.monotonic", side_effect=iter(range(30))):
                a.execute("app.example.com", {
                    "targets": [{"url": "http://app.example.com/run", "params": ["cmd"], "method": "POST"}],
                })
        self.assertTrue(all(m == "POST" for m, _ in calls))
        self.assertIn(b"cmd=", calls[0][1])


class TestCmdiProbeTimingFallback(unittest.TestCase):
    def test_timing_delay_confirms_blind_injection(self):
        # time.monotonic is only called inside _timed_send (baseline, then each
        # timing-template attempt) - the marker-reflection loop never calls it.
        # Baseline shows 0 delay; the first timing payload shows a 4.5s delay,
        # past the adapter's 3.5s threshold, so it confirms immediately.
        times = [10.0, 10.0, 20.0, 24.5]

        def fake(method, url, **kw):
            return _resp(body=b"no marker")

        a = CmdiProbeAdapter()
        with mock.patch.object(CmdiProbeAdapter, "http_request", side_effect=fake):
            with mock.patch("redops.adapters.exploitation.cmdi_probe.time.monotonic", side_effect=iter(times)):
                a.execute("app.example.com", {
                    "targets": [{"url": "http://app.example.com/run", "params": ["cmd"], "method": "GET"}],
                })
        parsed = a.parse(a.capture_stdout(None))
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["method"], "timing")

    def test_normal_jitter_does_not_confirm(self):
        # Baseline shows 0 delay; every one of the 5 timing templates only
        # shows 1s of jitter, below the 3.5s threshold, so nothing confirms.
        times = [0.0, 0.0]
        times += [10.0, 11.0] * 5

        def fake(method, url, **kw):
            return _resp(body=b"no marker")

        a = CmdiProbeAdapter()
        with mock.patch.object(CmdiProbeAdapter, "http_request", side_effect=fake):
            with mock.patch("redops.adapters.exploitation.cmdi_probe.time.monotonic", side_effect=iter(times)):
                a.execute("app.example.com", {
                    "targets": [{"url": "http://app.example.com/run", "params": ["cmd"], "method": "GET"}],
                })
        parsed = a.parse(a.capture_stdout(None))
        self.assertEqual(parsed, [])


class TestCmdiProbeFindings(unittest.TestCase):
    def test_normalize_and_produce_findings_reflection(self):
        a = CmdiProbeAdapter()
        normalized = a.normalize([{
            "url": "http://app.example.com/run", "param": "cmd",
            "payload": "; echo abc123 #", "method": "reflection",
            "evidence": "marker 'abc123' reflected in response",
        }])
        findings = a.produce_findings(normalized, "eng-1")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "critical")
        self.assertEqual(findings[0].cvss_score, 9.8)

    def test_normalize_and_produce_findings_timing(self):
        a = CmdiProbeAdapter()
        normalized = a.normalize([{
            "url": "http://app.example.com/run", "param": "cmd",
            "payload": "; sleep 5 #", "method": "timing",
            "evidence": "response delayed 4.5s beyond baseline after a sleep(5) payload",
        }])
        findings = a.produce_findings(normalized, "eng-1")
        self.assertEqual(findings[0].cvss_score, 8.6)


class TestCmdiExploitationOptionContract(unittest.TestCase):
    def test_llm_cannot_set_authority_keys(self):
        with self.assertRaises(TaskContractError):
            validate_llm_options("cmdi_exploitation", {"scope": "override"})

    def test_llm_can_set_targets(self):
        clean = validate_llm_options("cmdi_exploitation", {
            "targets": [{"url": "http://app.example.com/run", "params": ["cmd"], "method": "GET"}],
        })
        self.assertEqual(clean["targets"][0]["params"], ["cmd"])

    def test_sanitize_options_drops_non_http_target_urls(self):
        options = {"targets": [
            {"url": "http://ok.example.com/x", "params": ["cmd"]},
            {"url": "file:///etc/passwd", "params": ["cmd"]},
        ]}
        notes = sanitize_options("cmdi_exploitation", options, "NORMAL")
        self.assertEqual(len(options["targets"]), 1)
        self.assertTrue(any("dropped" in n for n in notes))


if __name__ == "__main__":
    unittest.main()
