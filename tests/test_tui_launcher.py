"""The launcher says what is missing instead of starting a broken TUI."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from typer.testing import CliRunner

from redops.tui import launcher


class TestLauncher(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fe = Path(self.tmp.name)
        (self.fe / "src").mkdir()
        (self.fe / "src" / "index.ts").write_text("// entry\n")

    def test_missing_bun_is_explained(self):
        with self.assertRaisesRegex(launcher.LauncherError, "needs Bun"):
            launcher.check(self.fe, which=lambda _: None)

    def test_old_bun_is_refused(self):
        with mock.patch.object(launcher, "_bun_version", return_value=(1, 2, 0)):
            with self.assertRaisesRegex(launcher.LauncherError, "Bun >= 1.3.14; found 1.2.0"):
                launcher.check(self.fe, which=lambda _: "/usr/bin/bun")

    def test_missing_packages_say_how_to_install(self):
        with mock.patch.object(launcher, "_bun_version", return_value=(1, 4, 4)):
            with self.assertRaisesRegex(launcher.LauncherError, "bun install --frozen-lockfile"):
                launcher.check(self.fe, which=lambda _: "/usr/bin/bun")

    def test_ready_install_returns_the_command(self):
        (self.fe / "node_modules" / "@opentui" / "core").mkdir(parents=True)
        with mock.patch.object(launcher, "_bun_version", return_value=(1, 4, 4)):
            cmd = launcher.check(self.fe, which=lambda _: "/usr/bin/bun")
        self.assertEqual(cmd, ["/usr/bin/bun", str(self.fe / "src" / "index.ts")])

    def test_the_real_frontend_is_packaged(self):
        self.assertTrue((launcher.FRONTEND / "src" / "index.ts").is_file())
        self.assertTrue((launcher.FRONTEND / "bun.lock").is_file())

    def test_cli_command_reports_a_launcher_failure_with_exit_1(self):
        from redops.main import app
        with mock.patch.object(launcher, "check", side_effect=launcher.LauncherError("no bun")):
            r = CliRunner().invoke(app, ["tui"])
        self.assertEqual(r.exit_code, 1)
        self.assertIn("no bun", r.output)

    def test_non_interactive_stdout_is_refused_before_starting(self):
        with mock.patch.object(launcher, "check", return_value=["bun", "x"]), \
                mock.patch.object(launcher.subprocess, "call") as call:
            self.assertEqual(launcher.launch(), 1)
        call.assert_not_called()


if __name__ == "__main__":
    unittest.main()
