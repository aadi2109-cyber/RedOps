"""_build_options: the data-derived options every exploitation/vuln_scan capability
gets from discovered findings, with no model involved (matches no-llm mode and is
layer 1 of the LLM path too).

Regression coverage for bugs found running a real full-pentest engagement against a
target on a non-standard HTTP port: several capabilities never got the discovered
port (and so were always scope_blocked against the capability's default_port=80),
ssrf/cmdi never got the "targets" list a param-reflecting probe needs at all, and
sqlmap/credential/xss/custom_request always silently probed "/" because the branch
read evidence["path"], a key ffuf's own finding evidence does not set (it sets the
top-level Finding.path field and evidence["value"] instead).
"""
from __future__ import annotations

import unittest

from redops.core.capability_registry import get_capability
from redops.core.planner import Planner
from redops.models.finding import Finding

ENG = "eng-1"
TARGET = "127.0.0.1"


class _FakeMemory:
    def __init__(self, findings: list[Finding]) -> None:
        self._findings = findings

    def get_findings(self, engagement_id=None, filters=None, phase=None):
        filters = filters or {}
        out = self._findings
        for key, val in filters.items():
            if key.endswith("__in"):
                field = key[: -len("__in")]
                out = [f for f in out if getattr(f, field, None) in val]
            else:
                out = [f for f in out if getattr(f, key, None) == val]
        return out


def _planner(findings: list[Finding]) -> Planner:
    p = Planner.__new__(Planner)
    p._memory = _FakeMemory(findings)
    return p


def _open_port(port: int, service: str = "http") -> Finding:
    return Finding(engagement_id=ENG, phase="scanning", title=f"{TARGET}:{port}", type="open_port",
                   target=TARGET, port=port, evidence={"service": service})


def _web_path(path: str) -> Finding:
    # Matches ffuf's real adapter output: the Finding's own .path field is set,
    # but evidence has no "path" key at all (only "value"/"url"/status/length).
    return Finding(engagement_id=ENG, phase="scanning", title=f"http://{TARGET}{path}", type="web_path",
                   target=f"http://{TARGET}{path}", path=path,
                   evidence={"value": path, "url": f"http://{TARGET}{path}", "status": 200, "length": 10})


def _web_param(url: str, param: str, method: str = "GET") -> Finding:
    return Finding(engagement_id=ENG, phase="scanning", title=url, type="web_param", target=url,
                   evidence={"url": url, "params": [param], "method": method})


def _web_form(url: str, param: str, method: str = "POST") -> Finding:
    # Matches form_crawler's real adapter output: evidence["url"] is the
    # form's own submit URL, confirmed to actually have an HTML <form> on it.
    return Finding(engagement_id=ENG, phase="scanning", title=url, type="web_form", target=url,
                   evidence={"url": url, "params": [param], "method": method})


class TestPortDerivation(unittest.TestCase):
    """vuln_scan/credential_exploitation/xss_exploitation/custom_request all read a
    single options["port"], same shape as the pre-existing "exploitation" branch."""

    def _port_for(self, cap_id: str, port: int = 8080) -> int | None:
        planner = _planner([_open_port(port)])
        options = planner._build_options(get_capability(cap_id), TARGET, ENG)
        return options.get("port")

    def test_vuln_scan_uses_discovered_port(self):
        self.assertEqual(self._port_for("vuln_scan"), 8080)

    def test_credential_exploitation_uses_discovered_port(self):
        self.assertEqual(self._port_for("credential_exploitation"), 8080)

    def test_xss_exploitation_uses_discovered_port(self):
        self.assertEqual(self._port_for("xss_exploitation"), 8080)

    def test_custom_request_uses_discovered_port(self):
        self.assertEqual(self._port_for("custom_request"), 8080)

    def test_no_open_port_means_no_port_option(self):
        planner = _planner([])
        options = planner._build_options(get_capability("vuln_scan"), TARGET, ENG)
        self.assertNotIn("port", options)


class TestSsrfCmdiTargetsAndPorts(unittest.TestCase):
    def test_ssrf_gets_targets_and_ports(self):
        planner = _planner([
            _open_port(8080),
            _web_param("http://127.0.0.1:8080/fetch?url=x", "url"),
        ])
        options = planner._build_options(get_capability("ssrf_exploitation"), TARGET, ENG)
        self.assertEqual(options["targets"][0]["params"], ["url"])
        # Without this, the scope check falls back to default_port=80 and
        # scope-blocks the capability even though every request in "targets"
        # is to an already-verified in-scope port.
        self.assertEqual(options["ports"], [8080])

    def test_cmdi_gets_targets_and_ports(self):
        planner = _planner([
            _open_port(8080),
            _web_param("http://127.0.0.1:8080/ping?host=x", "host"),
        ])
        options = planner._build_options(get_capability("cmdi_exploitation"), TARGET, ENG)
        self.assertEqual(options["targets"][0]["params"], ["host"])
        self.assertEqual(options["ports"], [8080])


class TestExploitationPathFromFinding(unittest.TestCase):
    """Regression: evidence["path"] is not a key ffuf's finding evidence sets
    (it uses "value"); reading it always silently fell back to "/"."""

    def test_exploitation_uses_the_finding_path_not_a_blank_fallback(self):
        planner = _planner([_open_port(8080), _web_path("/products")])
        options = planner._build_options(get_capability("exploitation"), TARGET, ENG)
        self.assertEqual(options["path"], "/products")

    def test_credential_exploitation_uses_the_finding_path(self):
        planner = _planner([_open_port(8080), _web_path("/login")])
        options = planner._build_options(get_capability("credential_exploitation"), TARGET, ENG)
        self.assertEqual(options["path"], "/login")

    def test_no_path_finding_falls_back_to_root(self):
        planner = _planner([_open_port(8080)])
        options = planner._build_options(get_capability("exploitation"), TARGET, ENG)
        self.assertNotIn("path", options)  # nothing discovered yet — no fallback forced


class TestExploitationPrefersAConfirmedForm(unittest.TestCase):
    """Regression: sqlmap's --forms crawl needs an actual <form> on the page it
    is pointed at. A generic web_path (e.g. a bare directory ffuf found) gives
    no such guarantee and sqlmap exits with "no forms found" when it has none —
    so a form_crawler-confirmed web_form finding must win when one exists.
    """

    def test_web_form_finding_wins_over_a_generic_web_path(self):
        planner = _planner([
            _open_port(8080),
            _web_path("/robots.txt"),
            _web_form("http://127.0.0.1:8080/vulnerabilities/sqli/", "id"),
        ])
        options = planner._build_options(get_capability("exploitation"), TARGET, ENG)
        self.assertEqual(options["path"], "/vulnerabilities/sqli/")

    def test_falls_back_to_web_path_when_no_form_was_confirmed(self):
        planner = _planner([_open_port(8080), _web_path("/products")])
        options = planner._build_options(get_capability("exploitation"), TARGET, ENG)
        self.assertEqual(options["path"], "/products")


if __name__ == "__main__":
    unittest.main()
