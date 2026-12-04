import json
import os
import tempfile
import unittest

import _path  # noqa: F401

from collector.__main__ import main as collector_main
from collector.release import build

FEED = os.path.join(os.path.dirname(__file__), "..", "feed", "2026-12-03.json")


class DailyReleaseTest(unittest.TestCase):
    def _build(self, mutate, tag=None):
        with open(FEED, encoding="utf-8") as f:
            feed = json.load(f)
        mutate(feed)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "2026-12-03.json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump(feed, f)
            n, out = build(p, os.path.join(d, "dist"), tag=tag)
            notes = None
            if out:
                with open(os.path.join(out, "release-notes.md"), encoding="utf-8") as f:
                    notes = f.read()
                with open(os.path.join(out, "advisories.json"), encoding="utf-8") as f:
                    self.adv = json.load(f)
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

    def test_default_tag(self):
        _, out, notes = self._build(lambda feed: None)
        self.assertEqual(os.path.basename(out), "v2026.12.03")
        self.assertEqual(self.adv["tag"], "v2026.12.03")
        self.assertTrue(notes.startswith("# security-checker v2026.12.03\n"))

    def test_rerelease_tag(self):
        _, out, notes = self._build(lambda feed: None, tag="v2026.12.03.1")
        self.assertEqual(os.path.basename(out), "v2026.12.03.1")
        self.assertEqual(self.adv["tag"], "v2026.12.03.1")
        self.assertEqual(self.adv["feed_date"], "2026-12-03")
        self.assertTrue(notes.startswith("# security-checker v2026.12.03.1\n"))
        self.assertIn("gh api repos/PermissionLabs/security-checker/releases/tags/v2026.12.03.1 ", notes)

    def test_bad_tag_rejected(self):
        for bad in ("v2026.12.04", "v2026.12.04.1", "v2026.12.03.0", "v2026.12.03.01", "v2026.12.03.100",
                    "v2026.12.03.1\n", "2026.12.03", "v2026.12.03.1;id", "../v2026.12.03"):
            with self.assertRaises(SystemExit, msg=bad):
                self._build(lambda feed: None, tag=bad)

    def test_cli_tag_must_match_date(self):
        with self.assertRaises(SystemExit) as cm:
            collector_main(["release", "--date", "2026-12-03", "--tag", "v2026.12.02.1", "--out", "unused"])
        self.assertIn("does not match feed date", str(cm.exception))

if __name__ == "__main__":
    unittest.main()
