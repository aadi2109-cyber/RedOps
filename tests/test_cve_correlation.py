"""CVE correlation matches the product by CPE, never by keywords in the CVE text."""
import io
import json
import unittest
import urllib.error
from unittest.mock import patch

import subprocess
from redops.adapters.scanning.rustscan import RustscanAdapter
from redops.adapters.scanning.nvd_cve import NvdCveAdapter, _cpe23

_NMAP_XML = """<nmaprun><host><address addr="127.0.0.1"/><hostnames><hostname name="localhost"/></hostnames>
<ports><port protocol="tcp" portid="9000"><state state="open"/>
<service name="http" product="SimpleHTTPServer" version="0.6" extrainfo="Python 3.12.3">
<cpe>cpe:/a:python:python:3.12.3</cpe></service></port>
<port protocol="tcp" portid="1111"><state state="open"/><service name="tcpwrapped"/></port>
</ports></host></nmaprun>"""


class _Resp:
    def __init__(self, payload):
        self._b = json.dumps(payload).encode()

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _run(services, responses):
    adapter = NvdCveAdapter()
    with patch("urllib.request.urlopen", side_effect=responses) as urlopen:
        adapter.execute("localhost", {"services": services})
    return adapter, urlopen


class TestCpe(unittest.TestCase):
    def test_nmap_cpe_is_kept_on_the_open_port_evidence(self):
        a = RustscanAdapter()

        def fake_run(cmd, **kw):
            if cmd[0] == "nmap":
                open(cmd[cmd.index("-oX") + 1], "w").write(_NMAP_XML)
            return subprocess.CompletedProcess(cmd, 0, "127.0.0.1 -> [9000,1111]\n" if cmd[0] == "rustscan" else "", "")

        a.run_command = fake_run
        with patch("shutil.which", return_value="/usr/bin/nmap"):
            proc = a.execute("127.0.0.1", {})
        norm = a.normalize(a.parse(a.capture_stdout(proc)))
        by_port = {n["port"]: n for n in norm}
        self.assertEqual(by_port[9000]["cpe"], ["cpe:/a:python:python:3.12.3"])
        self.assertNotIn("cpe", by_port[1111])

    def test_cpe_22_uri_becomes_cpe_23(self):
        self.assertEqual(_cpe23("cpe:/a:python:python:3.12.3"), "cpe:2.3:a:python:python:3.12.3:*:*:*:*:*:*:*")
        self.assertEqual(_cpe23("cpe:2.3:a:x:y:1:*:*:*:*:*:*:*"), "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*")
        self.assertEqual(_cpe23("not a cpe"), "")


class TestNvdLookup(unittest.TestCase):
    def test_queries_by_cpe_not_keywords(self):
        cve = {"vulnerabilities": [{"cve": {"id": "CVE-2099-1", "descriptions": [{"lang": "en", "value": "d"}],
                                            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]}}}]}
        adapter, urlopen = _run([{"service": "http", "version": "SimpleHTTPServer 0.6 Python 3.12.3",
                                  "cpe": ["cpe:/a:python:python:3.12.3"]}], [_Resp(cve)])
        url = urlopen.call_args[0][0].full_url
        self.assertIn("cpeName=cpe%3A2.3%3Aa%3Apython%3Apython%3A3.12.3", url)
        self.assertNotIn("keywordSearch", url)
        self.assertEqual([r["cve_id"] for r in adapter._findings_raw], ["CVE-2099-1"])
        self.assertEqual(adapter._findings_raw[0]["cvss_score"], 7.5)

    def test_service_without_cpe_is_not_guessed_from_keywords(self):
        adapter, urlopen = _run([{"service": "http", "version": "Python 3.12.3"}], [])
        urlopen.assert_not_called()
        self.assertEqual(adapter._findings_raw, [])
        self.assertTrue(any("no CPE" in w for w in adapter.report.warnings))
        self.assertEqual(adapter.report.failed, 0)  # not a coverage failure

    def test_unknown_cpe_404_means_no_cves_not_an_error(self):
        err = urllib.error.HTTPError("u", 404, "Not Found", {}, io.BytesIO(b""))
        adapter, _ = _run([{"service": "x", "version": "1", "cpe": ["cpe:/a:v:p:1"]}], [err])
        self.assertEqual(adapter.report.failed, 0)
        self.assertEqual(adapter._findings_raw, [])

    def test_network_error_is_recorded_as_failure(self):
        adapter, _ = _run([{"service": "x", "version": "1", "cpe": ["cpe:/a:v:p:1"]}], [OSError("down")])
        self.assertEqual(adapter.report.failed, 1)


if __name__ == "__main__":
    unittest.main()
