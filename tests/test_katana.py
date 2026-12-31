import unittest

from redops.adapters.scanning.katana import KatanaAdapter


class TestParse(unittest.TestCase):
    def test_extracts_query_params_from_crawled_urls(self):
        a = KatanaAdapter()
        raw = (
            '{"request":{"method":"GET","endpoint":'
            '"http://127.0.0.1:32768/vulnerabilities/sqli/?id=1&Submit=Submit",'
            '"source":"http://127.0.0.1:32768/"},"response":{"status_code":200}}\n'
        )
        parsed = a.parse(raw)
        self.assertEqual(len(parsed), 1)
        normalized = a.normalize(parsed)
        self.assertEqual(len(normalized), 1)
        self.assertEqual(normalized[0]["type"], "web_param")
        self.assertEqual(sorted(normalized[0]["params"]), ["Submit", "id"])
        self.assertEqual(normalized[0]["confidence"], "HIGH")

    def test_urls_without_query_params_are_skipped(self):
        a = KatanaAdapter()
        raw = '{"request":{"method":"GET","endpoint":"http://127.0.0.1:32768/about"}}\n'
        parsed = a.parse(raw)
        normalized = a.normalize(parsed)
        self.assertEqual(normalized, [])

    def test_lines_with_no_endpoint_are_rejected(self):
        a = KatanaAdapter()
        raw = '{"timestamp": "now"}\n{"request": {}}\n'
        self.assertEqual(a.parse(raw), [])
        self.assertTrue(a.report.failed)


if __name__ == "__main__":
    unittest.main()
