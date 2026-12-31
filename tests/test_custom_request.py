from __future__ import annotations

import json
import unittest
from unittest import mock

from redops.adapters.exploitation.custom_request import CustomRequestAdapter
from redops.core.option_schemas import sanitize_options
from redops.core.scope_aware_http import HttpResponse
from redops.core.task_contract import TaskContractError, validate_llm_options


def _resp(status=200, headers=None, body=b"ok", url="http://app.example.com/"):
    return HttpResponse(status=status, headers=headers or {}, body=body, url=url)


class TestCustomRequestAdapter(unittest.TestCase):
    def execute(self, options: dict, target="app.example.com", response=None, raise_exc=None):
        a = CustomRequestAdapter()
        captured = {}

        def fake(method, url, **kw):
            captured["method"] = method
            captured["url"] = url
            captured["kwargs"] = kw
            if raise_exc:
                raise raise_exc
            return response or _resp()

        with mock.patch.object(CustomRequestAdapter, "http_request", side_effect=fake):
            a.execute(target, options)
        result = json.loads(a.capture_stdout(None))
        a.cleanup()
        return captured, result

    def test_default_method_is_get_and_default_port_is_http(self):
        captured, result = self.execute({"path": "/foo"})
        self.assertEqual(captured["method"], "GET")
        self.assertEqual(captured["url"], "http://app.example.com:80/foo")
        self.assertEqual(result["status"], 200)

    def test_known_https_port_is_https(self):
        captured, _ = self.execute({"port": 8443, "path": "/"})
        self.assertEqual(captured["url"], "https://app.example.com:8443/")

    def test_unsafe_method_falls_back_to_get(self):
        captured, _ = self.execute({"path": "/", "method": "TRACE"})
        self.assertEqual(captured["method"], "GET")

    def test_allowed_method_is_passed_through(self):
        captured, _ = self.execute({"path": "/", "method": "post"})
        self.assertEqual(captured["method"], "POST")

    def test_host_and_content_length_headers_are_never_sent(self):
        captured, _ = self.execute({
            "path": "/", "headers": {"Host": "evil.example", "Content-Length": "999", "X-Foo": "bar"},
        })
        sent = captured["kwargs"]["headers"]
        self.assertNotIn("Host", sent)
        self.assertNotIn("Content-Length", sent)
        self.assertEqual(sent["X-Foo"], "bar")

    def test_body_is_encoded_and_forwarded(self):
        captured, result = self.execute({"path": "/", "method": "POST", "body": "a=1&b=2"})
        self.assertEqual(captured["kwargs"]["body"], b"a=1&b=2")
        self.assertEqual(result["request_body"], "a=1&b=2")

    def test_response_is_captured_as_evidence_not_a_finding(self):
        _, result = self.execute(
            {"path": "/"},
            response=_resp(status=500, headers={"x-debug": "1"}, body=b"boom"),
        )
        self.assertEqual(result["status"], 500)
        self.assertEqual(result["response_body"], "boom")
        a = CustomRequestAdapter()
        findings = a.produce_findings(a.normalize(a.parse(json.dumps(result))), "eng-1")
        self.assertEqual(findings, [])

    def test_rejected_destination_is_recorded_not_raised(self):
        from redops.core.scope_aware_http import DestinationRejected
        captured, result = self.execute({"path": "/"}, raise_exc=DestinationRejected("out of scope"))
        self.assertIn("error", result)
        self.assertIn("DestinationRejected", result["error"])


class TestCustomRequestOptionContract(unittest.TestCase):
    def test_llm_cannot_set_authority_keys(self):
        with self.assertRaises(TaskContractError):
            validate_llm_options("custom_request", {"scope": "override"})

    def test_llm_can_set_method_headers_body(self):
        clean = validate_llm_options("custom_request", {
            "path": "/x", "method": "POST", "headers": {"X-A": "1"}, "body": "{}",
        })
        self.assertEqual(clean["method"], "POST")

    def test_unsafe_method_value_is_rejected_at_the_contract(self):
        with self.assertRaises(TaskContractError):
            validate_llm_options("custom_request", {"method": "CONNECT"})

    def test_oversized_header_dict_is_rejected(self):
        with self.assertRaises(TaskContractError):
            validate_llm_options("custom_request", {"headers": {f"H{i}": "v" for i in range(30)}})

    def test_sanitize_options_strips_host_header_and_coerces_bad_method(self):
        options = {"path": "/x", "method": "weird", "headers": {"Host": "evil", "A": "1"}}
        notes = sanitize_options("custom_request", options, "NORMAL")
        self.assertEqual(options["method"], "GET")
        self.assertNotIn("Host", options["headers"])
        self.assertTrue(any("dropped" in n for n in notes))


if __name__ == "__main__":
    unittest.main()
