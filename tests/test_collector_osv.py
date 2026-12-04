import json
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import _path  # noqa: F401

from collector import http
from collector.http import FetchError, Fetcher, Response
from collector.sources import structured

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
START = NOW - timedelta(hours=36)


def _record(oid):
    return {"id": oid, "modified": "2026-12-03T10:00:00Z", "published": "2026-12-03T09:00:00Z",
            "summary": "test record", "affected": [{"package": {"ecosystem": "npm", "name": "scfx-" + oid.lower()},
                                                     "versions": ["1.0.0"]}]}


class FakeFetcher:
    """Serves the modified_id.csv for npm only and OSV records from a dict. No network."""

    def __init__(self, ids, fail=None):
        self.ids = ids
        self.fail = fail or {}  # oid -> list of FetchError to raise, in order
        self.calls = []
        self.lock = threading.Lock()

    def fetch(self, url, **kw):
        if url.startswith(structured.OSV_BUCKET):
            if "/npm/" not in url:
                return Response(url, 200, {}, b"")
            ts = "2026-12-03T10:00:00Z"
            body = "".join(f"{ts},{oid}\n" for oid in self.ids)
            return Response(url, 200, {}, body.encode())
        oid = url[len(structured.OSV_API):]
        with self.lock:
            self.calls.append(oid)
            errs = self.fail.get(oid)
            if errs:
                raise errs.pop(0)
        return Response(url, 200, {"content-type": "application/json"}, json.dumps(_record(oid)).encode())


class OsvDetailTests(unittest.TestCase):
    def test_every_id_in_window_gets_details(self):
        ids = [f"MAL-2026-{i}" for i in range(150)] + [f"PYSEC-2026-{i}" for i in range(70)]
        f = FakeFetcher(ids)
        res = structured.collect_osv(f, START, NOW)
        self.assertEqual(res.status, "ok")
        self.assertFalse(res.truncated)
        self.assertEqual(len(res.items), 220)
        self.assertEqual([i["id"] for i in res.items], ids)  # input order kept
        self.assertIn("detail-fetched=220, failed=0, skipped=0", res.note)

    def test_retry_once_on_5xx_and_timeout(self):
        ids = ["MAL-2026-1", "MAL-2026-2", "MAL-2026-3"]
        f = FakeFetcher(ids, fail={"MAL-2026-1": [FetchError("HTTP 503", status=503)],
                                   "MAL-2026-2": [FetchError("network error: TimeoutError")]})
        res = structured.collect_osv(f, START, NOW)
        self.assertEqual(res.status, "ok")
        self.assertEqual(len(res.items), 3)
        self.assertEqual(f.calls.count("MAL-2026-1"), 2)
        self.assertEqual(f.calls.count("MAL-2026-2"), 2)

    def test_failures_after_retry_are_partial_with_counts(self):
        ids = ["MAL-2026-1", "MAL-2026-2", "MAL-2026-3"]
        f = FakeFetcher(ids, fail={"MAL-2026-1": [FetchError("HTTP 502", status=502), FetchError("HTTP 502", status=502)],
                                   "MAL-2026-2": [FetchError("HTTP 404", status=404)]})
        res = structured.collect_osv(f, START, NOW)
        self.assertEqual(res.status, "partial")
        self.assertEqual([i["id"] for i in res.items], ["MAL-2026-3"])
        self.assertIn("detail-fetched=1, failed=2, skipped=0", res.note)
        self.assertEqual(f.calls.count("MAL-2026-2"), 1)  # 4xx is not retried

    def test_hard_upper_bound(self):
        ids = [f"MAL-2026-{i}" for i in range(12)]
        f = FakeFetcher(ids)
        with mock.patch.object(structured, "OSV_DETAIL_MAX", 5):
            res = structured.collect_osv(f, START, NOW)
        self.assertEqual(len(f.calls), 5)
        self.assertTrue(res.truncated)
        self.assertEqual(res.status, "partial")
        self.assertIn("skipped=7", res.note)

    def test_worker_bound(self):
        self.assertLessEqual(structured.OSV_DETAIL_WORKERS, 8)


class FetcherThreadingTests(unittest.TestCase):
    def test_wait_keeps_host_interval_across_threads(self):
        f = Fetcher()
        slots = []
        orig = http.time.monotonic

        def wait():
            f._wait("example.invalid")
            slots.append(orig())

        with mock.patch.dict(http.HOST_INTERVAL, {"example.invalid": 0.02}):
            threads = [threading.Thread(target=wait) for _ in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        slots.sort()
        self.assertGreaterEqual(slots[-1] - slots[0], 5 * 0.02 - 0.005)


if __name__ == "__main__":
    unittest.main()
