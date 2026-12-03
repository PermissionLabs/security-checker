import json
import os
import tempfile
import unittest

import _path  # noqa: F401

from collector.release import build

FEED = os.path.join(os.path.dirname(__file__), "..", "feed", "2026-12-03.json")


class DailyReleaseTest(unittest.TestCase):
    def _build(self, mutate):
        with open(FEED, encoding="utf-8") as f:
            feed = json.load(f)
        mutate(feed)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "2026-12-03.json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump(feed, f)
            n, out = build(p, os.path.join(d, "dist"))
            notes = open(os.path.join(out, "release-notes.md"), encoding="utf-8").read() if out else None
            return n, out, notes

    def test_release_even_without_actionable_items(self):
        def no_action(feed):
            for i in feed["items"]:
                i["actionable"] = False
        n, out, notes = self._build(no_action)
        self.assertEqual(n, 0)
        self.assertIsNotNone(out)
        self.assertIn("No action needed today", notes)

    def test_no_release_for_empty_feed(self):
        def empty(feed):
            feed["items"] = []
        n, out, _ = self._build(empty)
        self.assertIsNone(out)


if __name__ == "__main__":
    unittest.main()
