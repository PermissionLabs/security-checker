"""Collection window: a skipped day must not leave a gap."""
import json
import os
import shutil
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone

import _path  # noqa: F401

from collector.run import MAX_CATCHUP_DAYS, _window_start

END = datetime(2026, 12, 7, 0, 5, tzinfo=timezone.utc)
TODAY = date(2026, 12, 7)


class WindowTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.td)

    def feed(self, day, end):
        with open(os.path.join(self.td, f"{day.isoformat()}.json"), "w") as f:
            json.dump({"window": {"start": "x", "end": end}}, f)

    def test_no_previous_feed_uses_default(self):
        self.assertEqual(_window_start(self.td, TODAY, END, 36), END - timedelta(hours=36))

    def test_previous_feed_inside_default_window_keeps_default(self):
        self.feed(date(2026, 12, 6), "2026-12-06T02:25:39Z")
        self.assertEqual(_window_start(self.td, TODAY, END, 36), END - timedelta(hours=36))

    def test_skipped_day_starts_at_previous_end(self):
        self.feed(date(2026, 12, 4), "2026-12-04T04:26:18Z")
        self.assertEqual(_window_start(self.td, TODAY, END, 36),
                         datetime(2026, 12, 4, 4, 26, 18, tzinfo=timezone.utc))

    def test_only_latest_earlier_feed_counts(self):
        self.feed(date(2026, 12, 3), "2026-12-03T00:00:00Z")
        self.feed(date(2026, 12, 5), "2026-12-05T01:00:00Z")
        self.assertEqual(_window_start(self.td, TODAY, END, 36),
                         datetime(2026, 12, 5, 1, 0, tzinfo=timezone.utc))

    def test_catchup_is_capped(self):
        self.feed(date(2026, 12, 1), "2026-11-20T00:00:00Z")
        self.assertEqual(_window_start(self.td, TODAY, END, 36), END - timedelta(days=MAX_CATCHUP_DAYS))

    def test_unreadable_previous_feed_is_skipped(self):
        with open(os.path.join(self.td, "2026-12-06.json"), "w") as f:
            f.write("{not json")
        self.feed(date(2026, 12, 4), "2026-12-04T04:26:18Z")
        self.assertEqual(_window_start(self.td, TODAY, END, 36),
                         datetime(2026, 12, 4, 4, 26, 18, tzinfo=timezone.utc))


if __name__ == "__main__":
    unittest.main()
