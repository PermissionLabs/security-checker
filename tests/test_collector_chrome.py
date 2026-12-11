import json
import unittest
from datetime import datetime, timedelta, timezone

import _path  # noqa: F401

from collector.http import FetchError, Response
from collector.sources import vendor

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)


def _rel(version, fraction, group="200", end=None):
    serving = {"startTime": "2026-12-09T19:56:35Z"}
    if end:
        serving["endTime"] = end
    return {"version": version, "fraction": fraction, "fractionGroup": group, "serving": serving}


# Shape of the API answer on 2026-12-10: 160 at 0.5 %, 159.0.8154.59 fully served.
EARLY_ROLLOUT = [
    _rel("160.0.8195.19", 0.005),
    _rel("159.0.8154.59", 1, group="199"),
    _rel("159.0.8154.59", 0),
    _rel("159.0.8154.58", 0.2475),
    _rel("158.0.8127.110", 0.005),
    _rel("158.0.8127.109", 0.2475),
    _rel("158.0.8127.108", 0.495),
]


class FakeFetcher:
    def __init__(self, releases):
        self.releases = releases

    def fetch(self, url, **kw):
        if url == vendor.CHROME_VH:
            return Response(url, 200, {}, json.dumps({"releases": self.releases}).encode())
        raise FetchError("not served in this test")


class ChromeStableTest(unittest.TestCase):
    def test_early_rollout_is_not_latest(self):
        self.assertEqual(vendor.chrome_available_stable(EARLY_ROLLOUT), "159.0.8154.59")

    def test_full_rollout_is_latest(self):
        rels = [_rel("160.0.8195.19", 1, group="199")] + EARLY_ROLLOUT[1:]
        self.assertEqual(vendor.chrome_available_stable(rels), "160.0.8195.19")

    def test_shares_add_up_within_a_group_only(self):
        self.assertEqual(vendor.chrome_available_stable(
            [_rel("160.0.0.2", 0.3), _rel("160.0.0.1", 0.3), _rel("159.0.0.1", 0.4)]), "160.0.0.1")
        self.assertEqual(vendor.chrome_available_stable(
            [_rel("160.0.0.1", 0.3, group="1"), _rel("160.0.0.1", 0.3, group="2"),
             _rel("159.0.0.1", 0.7, group="1"), _rel("159.0.0.1", 0.7, group="2")]), "159.0.0.1")

    def test_ended_and_malformed_releases_are_ignored(self):
        rels = [_rel("161.0.0.1", 1, end="2026-12-09T20:00:00Z"), _rel("not-a-version", 1),
                _rel("162.0.0.1", None), _rel("163.0.0.1", "1"), {}, _rel("159.0.0.1", 1)]
        self.assertEqual(vendor.chrome_available_stable(rels), "159.0.0.1")
        self.assertIsNone(vendor.chrome_available_stable([]))

    def test_collect_sets_the_reference(self):
        _, vh = vendor.collect_chrome(FakeFetcher(EARLY_ROLLOUT), NOW - timedelta(hours=36), NOW)
        self.assertEqual(vh.reference, {"chrome": {"mac_stable": "159.0.8154.59", "source_id": "chrome_versionhistory"}})

    def test_collect_without_usable_releases_is_empty(self):
        _, vh = vendor.collect_chrome(FakeFetcher([]), NOW - timedelta(hours=36), NOW)
        self.assertEqual(vh.status, "empty")
        self.assertFalse(vh.reference)


if __name__ == "__main__":
    unittest.main()
