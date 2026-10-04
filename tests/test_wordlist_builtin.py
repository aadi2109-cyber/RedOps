"""Tests for the ffuf wordlist sentinel ('builtin') and path-safety checks."""
from __future__ import annotations

import logging
import sys
import pathlib
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.adapters.scanning import ffuf
from redops.core.option_schemas import clean_wordlist, sanitize_options


class TestBuiltinSentinel(unittest.TestCase):
    def test_builtin_accepted_by_sanitizer(self):
        wl, notes = clean_wordlist("builtin")
        self.assertEqual(wl, "builtin")
        self.assertEqual(notes, [])

    def test_builtin_survives_sanitize_options(self):
        opts = {"ports": [80], "wordlist": "builtin"}
        sanitize_options("web_path_discovery", opts, "NORMAL")
        self.assertEqual(opts["wordlist"], "builtin")

    def test_outside_path_still_rejected(self):
        for bad in ("/etc/shadow", "/usr/share/../../etc/passwd",
                    "/usr/share/definitely-not-here.txt", "builtin/../../etc/passwd"):
            wl, notes = clean_wordlist(bad)
            self.assertIsNone(wl, bad)
            self.assertTrue(notes, bad)

    def test_sanitize_options_drops_outside_path(self):
        opts = {"wordlist": "/etc/passwd"}
        sanitize_options("web_path_discovery", opts, "NORMAL")
        self.assertNotIn("wordlist", opts)


class TestFfufResolve(unittest.TestCase):
    def test_builtin_uses_installed_candidate(self):
        with tempfile.NamedTemporaryFile() as f:
            with mock.patch.object(ffuf, "_WORDLIST_CANDIDATES", [f.name]):
                path, is_file = ffuf._resolve_wordlist("builtin")
        self.assertEqual((path, is_file), (f.name, True))

    def test_builtin_falls_back_with_warning(self):
        with mock.patch.object(ffuf, "_WORDLIST_CANDIDATES", ["/nonexistent/x.txt"]):
            with self.assertLogs("redops.adapters.scanning.ffuf", level=logging.WARNING):
                content, is_file = ffuf._resolve_wordlist("builtin")
        self.assertFalse(is_file)
        self.assertIn("admin", content.splitlines())


if __name__ == "__main__":
    unittest.main()
