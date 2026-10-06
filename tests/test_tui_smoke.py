"""Textual smoke test: the app starts, lists engagements, and opens the new-engagement form."""
from __future__ import annotations

import unittest
from unittest.mock import patch

import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))


class TestTuiSmoke(unittest.IsolatedAsyncioTestCase):
    async def test_starts_and_opens_new_engagement_form(self):
        from redops.tui.app import RedOpsApp, NewEngagementModal
        with patch("redops.tui.app._load_engagements", return_value=[("eng-1", "localhost", "full-pentest", "complete")]):
            app = RedOpsApp()
            async with app.run_test() as pilot:
                await pilot.pause()
                table = app.screen.query_one("#engagements")
                self.assertEqual(table.row_count, 1)
                await pilot.press("n")
                await pilot.pause()
                self.assertIsInstance(app.screen, NewEngagementModal)


if __name__ == "__main__":
    unittest.main()
