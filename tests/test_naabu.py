import subprocess
import unittest
from unittest import mock

from redops.adapters.scanning.naabu import NaabuAdapter


class TestCommand(unittest.TestCase):
    def execute(self, options: dict, target="127.0.0.1"):
        a = NaabuAdapter()
        captured = {}

        def fake(command, **kw):
            captured["command"] = command
            return subprocess.CompletedProcess(command, 0, "", "")

        with mock.patch.object(NaabuAdapter, "run_command", side_effect=fake):
            a.execute(target, options)
        return captured

    def test_explicit_ports_are_passed(self):
        cmd = self.execute({"ports": "80,443"})["command"]
        self.assertIn("-p", cmd)
        self.assertEqual(cmd[cmd.index("-p") + 1], "80,443")

    def test_no_ports_scans_top_ports(self):
        cmd = self.execute({})["command"]
        self.assertIn("-top-ports", cmd)

    def test_junk_port_spec_is_rejected(self):
        with self.assertRaises(ValueError):
            self.execute({"ports": "80; rm -rf /"})


class TestParse(unittest.TestCase):
    def test_parses_jsonl_rows(self):
        a = NaabuAdapter()
        raw = '{"ip":"127.0.0.1","port":32768,"protocol":"tcp"}\n'
        parsed = a.parse(raw)
        self.assertEqual(len(parsed), 1)
        normalized = a.normalize(parsed)
        self.assertEqual(normalized[0]["port"], 32768)
        self.assertEqual(normalized[0]["type"], "open_port")

    def test_garbage_output_is_not_a_clean_empty_result(self):
        a = NaabuAdapter()
        a.parse("not json\nalso not json")
        self.assertTrue(a.report.failed)


if __name__ == "__main__":
    unittest.main()
