import subprocess
import unittest
from pathlib import Path
from unittest import mock

from redops.adapters.scanning.nuclei import NucleiAdapter


class TestCommand(unittest.TestCase):
    def execute(self, options: dict, target="app.example.com"):
        a = NucleiAdapter()
        captured = {}

        def fake(command, **kw):
            captured["command"] = command
            return subprocess.CompletedProcess(command, 0, "", "")

        with mock.patch.object(NucleiAdapter, "run_command", side_effect=fake):
            a.execute(target, options)
        a.cleanup()
        return captured

    def test_non_standard_port_is_plain_http_not_https(self):
        # Regression: used to default to https for any port outside a hardcoded
        # {80, 8080, 8000}, breaking every plain-HTTP target on another port
        # (e.g. a docker-mapped port like DVWA's 32768).
        cmd = self.execute({"port": 32768})["command"]
        self.assertEqual(cmd[cmd.index("-u") + 1], "http://app.example.com:32768")

    def test_known_https_port_is_https(self):
        cmd = self.execute({"port": 8443})["command"]
        self.assertEqual(cmd[cmd.index("-u") + 1], "https://app.example.com:8443")

    def test_no_port_falls_back_to_bare_target(self):
        cmd = self.execute({})["command"]
        self.assertEqual(cmd[cmd.index("-u") + 1], "http://app.example.com")

    def test_uses_jsonl_export_not_json_export(self):
        # Regression: "-json-export" writes one JSON array for the whole run, not one
        # object per line; parse() reads the file line by line expecting JSONL, so a
        # compact single-line array came back as one list "result" and crashed
        # normalize() with "'list' object has no attribute 'get'". "-jsonl-export"
        # is nuclei's actual JSON-Lines flag.
        cmd = self.execute({})["command"]
        self.assertIn("-jsonl-export", cmd)
        self.assertNotIn("-json-export", cmd)


class TestEnsureTemplates(unittest.TestCase):
    # Regression: `redops tools install` pins and verifies the nuclei *binary*
    # only; the template set is a separate, unpinned git checkout nuclei itself
    # manages. Without it nuclei refuses every scan ("no templates provided for
    # scan") and the adapter never even tried to fetch them.

    def test_skips_update_when_templates_already_present(self):
        with mock.patch.object(Path, "home", return_value=Path("/fake-home")), \
             mock.patch.object(Path, "is_dir", return_value=True), \
             mock.patch.object(Path, "glob", return_value=iter(["a.yaml"])), \
             mock.patch("subprocess.run") as run:
            NucleiAdapter._ensure_templates()
            run.assert_not_called()

    def test_runs_update_templates_when_missing(self):
        with mock.patch.object(Path, "home", return_value=Path("/fake-home")), \
             mock.patch.object(Path, "is_dir", return_value=False), \
             mock.patch("subprocess.run") as run:
            NucleiAdapter._ensure_templates()
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0], ["nuclei", "-update-templates"])

    def test_never_raises_if_update_fails(self):
        with mock.patch.object(Path, "home", return_value=Path("/fake-home")), \
             mock.patch.object(Path, "is_dir", return_value=False), \
             mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired("nuclei", 120)):
            NucleiAdapter._ensure_templates()  # must not raise


class TestParse(unittest.TestCase):
    def test_a_json_array_line_is_rejected_not_passed_through(self):
        a = NucleiAdapter()
        raw = '[{"template-id": "x"}, {"template-id": "y"}]'
        self.assertEqual(a.parse(raw), [])

    def test_jsonl_objects_parse_normally(self):
        a = NucleiAdapter()
        raw = '{"template-id": "x"}\n{"template-id": "y"}\n'
        self.assertEqual(len(a.parse(raw)), 2)


if __name__ == "__main__":
    unittest.main()
