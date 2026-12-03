"""Local feed cache (verified feeds only, 90-day window) and the collector's
runtime table / release changes."""
import hashlib
import json
import os
import tempfile
import unittest
from datetime import date, datetime, timezone

import _feed
from _path import ROOT

from checklib import feedcache
from checklib.jsonschema_lite import validate
from collector.release import build
from collector.run import load_schema
from collector.sources import runtimes as rt_source


def put(td, name, doc):
    p = os.path.join(td, name)
    os.makedirs(p, exist_ok=True)
    path = os.path.join(p, "advisories.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f)
    with open(path, "rb") as f:
        return path, hashlib.sha256(f.read()).hexdigest()


class FeedCacheTests(unittest.TestCase):
    def test_add_load_window_and_tamper(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as state:
            for d in ("2026-08-01", "2026-11-20", "2026-12-03"):
                path, sha = put(src, d, _feed.advisories(feed_date=d))
                feedcache.add(state, path, sha)
            docs, problems = feedcache.load(state, date(2026, 12, 3), days=90)
            self.assertEqual([d["feed_date"] for d in docs], ["2026-11-20", "2026-12-03"])  # 08-01 pruned
            self.assertEqual(problems, [])
            self.assertFalse(os.path.exists(os.path.join(state, "feed-cache", "v2026.08.01.json")))
            with open(os.path.join(state, "feed-cache", "v2026.11.20.json"), "a") as f:
                f.write(" ")
            docs, problems = feedcache.load(state, date(2026, 12, 3), days=90)
            self.assertEqual([d["feed_date"] for d in docs], ["2026-12-03"])
            self.assertEqual(problems[0]["what"], "feed-cache/v2026.11.20")

    def test_add_refuses_unverified_bytes(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as state:
            path, _ = put(src, "x", _feed.advisories())
            with self.assertRaises(ValueError):
                feedcache.add(state, path, "0" * 64)

    def test_merge_newest_wins_and_alias_dedupe(self):
        old = _feed.advisories([_feed.item("GHSA-scfx-http-0001", "npm", "scfx-http", [{"introduced": "0", "fixed": "1.2.5"}])],
                               feed_date="2026-12-01")
        new_rec = _feed.item("CVE-2026-50001", "npm", "scfx-http", [{"introduced": "0", "fixed": "1.2.6"}],
                             aliases=["GHSA-scfx-http-0001"])
        new = _feed.advisories([new_rec], feed_date="2026-12-03", runtimes=None)
        items, _, runtimes, feeds = feedcache.merge([old, new])
        self.assertEqual([i["id"] for i in items], ["CVE-2026-50001"])
        self.assertIsNotNone(runtimes)  # last doc that had a table
        self.assertEqual([f["label"] for f in feeds], ["v2026.12.01", "v2026.12.03"])


class BackfillTests(unittest.TestCase):
    def test_backfill_selection(self):
        import fetch_verify
        tags = ["v2026.12.03", "v2026.12.01", "v2026.09.01", "v2026.11.30.2", "bad", "v2026.12.04"]
        got = fetch_verify.backfill_tags(tags, date(2026, 12, 3), 30, {"v2026.12.03"})
        self.assertEqual(got, ["v2026.11.30.2", "v2026.12.01"])  # future, too old, cached and invalid skipped


class RuntimeSourceTests(unittest.TestCase):
    SAMPLE = {"result": {"releases": [
        {"name": "3.14", "releaseDate": "2025-10-07", "isLts": False, "isEol": False, "eolFrom": "2030-10-31",
         "isMaintained": True, "latest": {"name": "3.14.10", "date": "2026-10-25"}},
        {"name": "3.8", "releaseDate": "2019-10-14", "isLts": False, "isEol": True, "eolFrom": "2024-10-07",
         "isMaintained": False, "latest": {"name": "3.8.20", "date": "2024-09-06"}},
        {"name": "bad name; id", "isEol": True},
        {"name": "1.0", "isEol": True, "eolFrom": None, "latest": None},
    ]}}

    def test_normalize(self):
        p = rt_source.normalize_product("python", self.SAMPLE)
        self.assertEqual([c["cycle"] for c in p["cycles"]], ["3.14", "3.8", "1.0"])
        self.assertEqual(p["cycles"][0]["eol"], "2030-10-31")
        self.assertIs(p["cycles"][2]["eol"], True)
        self.assertIsNone(p["cycles"][2]["latest"])

    def test_collect_with_fake_fetcher(self):
        class R:
            def __init__(self, d):
                self.d = d

            def json(self):
                return self.d

        class F:
            def fetch(self, url, **kw):
                assert url.startswith("https://endoflife.date/api/v1/products/")
                return R(RuntimeSourceTests.SAMPLE)
        res = rt_source.collect_runtimes(F(), datetime(2026, 12, 3, tzinfo=timezone.utc), products=["python"])
        table = res.extra["runtimes"]
        schema = load_schema()
        self.assertEqual(validate(table, schema["$defs"]["runtimes"], root=schema), [])
        self.assertEqual(res.status, "ok")

    def test_skill_and_collector_product_lists_agree(self):
        from checklib.evaluate import RUNTIME_PRODUCTS
        used = {p for p, _ in RUNTIME_PRODUCTS.values() if p}
        self.assertEqual(used, set(rt_source.PRODUCTS))


class ReleaseTests(unittest.TestCase):
    def test_release_carries_all_items_and_runtimes(self):
        feed = _feed.feed()
        with tempfile.TemporaryDirectory() as td:
            fp = os.path.join(td, "2026-12-03.json")
            with open(fp, "w", encoding="utf-8") as f:
                json.dump(feed, f)
            n, out = build(fp, td)
            with open(os.path.join(out, "advisories.json"), encoding="utf-8") as f:
                adv = json.load(f)
        schema = load_schema()
        self.assertEqual(validate(adv, schema["$defs"]["advisories"], root=schema), [])
        self.assertEqual(len(adv["items"]), len(feed["items"]))
        self.assertLess(n, len(feed["items"]))  # n counts actionable only
        self.assertIn("runtimes", adv)

    def test_committed_feed_has_runtimes(self):
        with open(os.path.join(ROOT, "feed", "2026-12-03.json"), encoding="utf-8") as f:
            doc = json.load(f)
        self.assertEqual(doc["schema_version"], "1.1")
        self.assertIn("python", doc["runtimes"]["products"])


if __name__ == "__main__":
    unittest.main()
