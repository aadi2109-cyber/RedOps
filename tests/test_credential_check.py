from __future__ import annotations

import json
import unittest
from unittest import mock

from redops.adapters.exploitation.credential_check import CredentialCheckAdapter
from redops.core.option_schemas import sanitize_options
from redops.core.scope_aware_http import HttpResponse
from redops.core.task_contract import validate_llm_options


def _resp(status=200, headers=None, body=b"", url="http://app.example.com/login"):
    return HttpResponse(status=status, headers=headers or {}, body=body, url=url)


class TestCredentialCheckAdapter(unittest.TestCase):
    def execute(self, options: dict, responses, target="app.example.com"):
        """``responses`` is a list of HttpResponse to hand out in order, one per request."""
        a = CredentialCheckAdapter()
        it = iter(responses)

        def fake(method, url, **kw):
            return next(it)

        with mock.patch.object(CredentialCheckAdapter, "http_request", side_effect=fake):
            a.execute(target, options)
        result = json.loads(a.capture_stdout(None))
        a.cleanup()
        return result

    def test_every_attempt_fails_like_the_fingerprint_means_no_hit(self):
        # Fingerprint + every credential get the exact same 200 "invalid password" page.
        responses = [_resp(200, body=b"invalid password")] * 11
        result = self.execute({"path": "/login"}, responses)
        self.assertEqual(result["hits"], [])

    def test_a_response_that_breaks_the_failure_pattern_is_a_hit(self):
        # Fingerprint: 200 with a failure marker. First real attempt: 302 (different
        # status) -- the strongest success signal -- so it stops right there.
        responses = [_resp(200, body=b"invalid password"), _resp(302, headers={"location": "/dashboard"})]
        result = self.execute({"path": "/login"}, responses)
        self.assertEqual(len(result["hits"]), 1)
        self.assertEqual(result["hits"][0]["username"], "admin")
        self.assertEqual(result["hits"][0]["password"], "admin")
        self.assertEqual(result["attempts"], 2)  # stopped after the first hit

    def test_redirect_fingerprint_needs_a_different_location_to_count_as_a_hit(self):
        # Both the fingerprint and the first attempt redirect (302) back to /login --
        # same failure pattern, not a hit.
        responses = [_resp(302, headers={"location": "/login?error=1"})] + \
                    [_resp(302, headers={"location": "/login?error=1"})] * 10
        result = self.execute({"path": "/login"}, responses)
        self.assertEqual(result["hits"], [])

    def test_redirect_fingerprint_with_a_different_location_is_a_hit(self):
        responses = [
            _resp(302, headers={"location": "/login?error=1"}),  # fingerprint (failure)
            _resp(302, headers={"location": "/dashboard"}),       # admin/admin -> success
        ]
        result = self.execute({"path": "/login"}, responses)
        self.assertEqual(len(result["hits"]), 1)

    def test_stops_scanning_once_a_hit_is_found(self):
        responses = [_resp(200, body=b"invalid")] + [_resp(302, headers={"location": "/home"})] + \
                    [_resp(200, body=b"would have been a second hit if reached")] * 9
        result = self.execute({"path": "/login"}, responses)
        self.assertEqual(len(result["hits"]), 1)
        self.assertEqual(result["attempts"], 2)

    def test_custom_form_field_names_are_used_in_the_request(self):
        a = CredentialCheckAdapter()
        captured = []

        def fake(method, url, **kw):
            captured.append(kw.get("body"))
            return _resp(200, body=b"invalid")

        with mock.patch.object(CredentialCheckAdapter, "http_request", side_effect=fake):
            a.execute("app.example.com", {"path": "/login", "user_field": "user", "pass_field": "pwd"})
        self.assertIn(b"user=", captured[0])
        self.assertIn(b"pwd=", captured[0])


class TestCredentialExploitationOptionContract(unittest.TestCase):
    def test_llm_cannot_set_authority_keys(self):
        from redops.core.task_contract import TaskContractError
        with self.assertRaises(TaskContractError):
            validate_llm_options("credential_exploitation", {"approved": True})

    def test_llm_can_set_form_field_names(self):
        clean = validate_llm_options("credential_exploitation", {
            "path": "/admin/login", "user_field": "user", "pass_field": "pwd",
        })
        self.assertEqual(clean["user_field"], "user")

    def test_sanitize_options_drops_empty_field_names(self):
        options = {"path": "/login", "user_field": "", "pass_field": "pwd"}
        notes = sanitize_options("credential_exploitation", options, "NORMAL")
        self.assertNotIn("user_field", options)
        self.assertEqual(options["pass_field"], "pwd")
        self.assertTrue(any("dropped" in n for n in notes))


if __name__ == "__main__":
    unittest.main()
