"""engagement_overrides.py: per-engagement adapter pins and the seed cookie."""
from __future__ import annotations

import unittest

from redops.core import engagement_overrides as O


class TestToolPins(unittest.TestCase):
    def test_pins_are_per_engagement_and_can_be_cleared(self):
        O.set_tool_pins("e1", {"port_scan": "naabu"})
        self.addCleanup(O.clear_tool_pins, "e1")
        self.assertEqual(O.get_tool_pins("e1"), {"port_scan": "naabu"})
        self.assertEqual(O.get_tool_pins("e2"), {})
        O.clear_tool_pins("e1")
        self.assertEqual(O.get_tool_pins("e1"), {})

    def test_get_returns_a_copy_not_the_live_dict(self):
        O.set_tool_pins("e1", {"port_scan": "naabu"})
        self.addCleanup(O.clear_tool_pins, "e1")
        got = O.get_tool_pins("e1")
        got["port_scan"] = "rustscan"
        self.assertEqual(O.get_tool_pins("e1"), {"port_scan": "naabu"})

    def test_setting_an_empty_dict_clears_it(self):
        O.set_tool_pins("e1", {"port_scan": "naabu"})
        O.set_tool_pins("e1", {})
        self.assertEqual(O.get_tool_pins("e1"), {})


class TestSeedCookie(unittest.TestCase):
    def test_cookie_is_per_engagement_and_can_be_cleared(self):
        O.set_seed_cookie("e1", "PHPSESSID=abc123")
        self.addCleanup(O.clear_seed_cookie, "e1")
        self.assertEqual(O.get_seed_cookie("e1"), "PHPSESSID=abc123")
        self.assertIsNone(O.get_seed_cookie("e2"))
        O.clear_seed_cookie("e1")
        self.assertIsNone(O.get_seed_cookie("e1"))

    def test_setting_an_empty_string_clears_it(self):
        O.set_seed_cookie("e1", "PHPSESSID=abc123")
        O.set_seed_cookie("e1", "")
        self.assertIsNone(O.get_seed_cookie("e1"))


class TestClearAll(unittest.TestCase):
    def test_clear_all_forgets_both_stores(self):
        O.set_tool_pins("e1", {"port_scan": "naabu"})
        O.set_seed_cookie("e1", "PHPSESSID=abc123")
        O.clear_all("e1")
        self.assertEqual(O.get_tool_pins("e1"), {})
        self.assertIsNone(O.get_seed_cookie("e1"))


if __name__ == "__main__":
    unittest.main()
