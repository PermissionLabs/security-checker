import unittest

from _path import ROOT  # noqa: F401

from checklib.versions import (compare, ghsa_range_to_canonical, is_affected, node_range_to_canonical,
                               osv_ranges_to_canonical)


class CompareTests(unittest.TestCase):
    def test_semver_prerelease(self):
        self.assertLess(compare("npm", "1.0.0-alpha", "1.0.0-alpha.1"), 0)
        self.assertLess(compare("npm", "1.0.0-alpha.1", "1.0.0-beta"), 0)
        self.assertLess(compare("npm", "1.0.0-rc.1", "1.0.0"), 0)
        self.assertLess(compare("npm", "1.9.0", "1.10.0"), 0)
        self.assertEqual(compare("npm", "1.0.0+build.5", "1.0.0"), 0)

    def test_go_v_prefix(self):
        self.assertLess(compare("Go", "v0.9.1", "0.10.0"), 0)

    def test_pep440(self):
        order = ["1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.1"]
        for a, b in zip(order, order[1:]):
            self.assertLess(compare("PyPI", a, b), 0, (a, b))
        self.assertEqual(compare("PyPI", "1.0", "1.0.0"), 0)

    def test_generic(self):
        self.assertLess(compare(None, "158.0.8127.89", "158.0.8127.107"), 0)
        self.assertLess(compare(None, "26.7", "26.7.3"), 0)
        self.assertEqual(compare(None, "15.0", "15"), 0)

    def test_zero_sentinel(self):
        self.assertLess(compare("npm", "0", "0.0.1"), 0)


class RangeTests(unittest.TestCase):
    def test_ghsa_simple(self):
        c = ghsa_range_to_canonical("< 0.8.2")
        self.assertTrue(is_affected("npm", "0.8.1", c["ranges"], c["versions"]))
        self.assertFalse(is_affected("npm", "0.8.2", c["ranges"], c["versions"]))

    def test_ghsa_bounded(self):
        c = ghsa_range_to_canonical(">= 2.0.0, < 2.9.3")
        self.assertFalse(is_affected("npm", "1.9.9", c["ranges"]))
        self.assertTrue(is_affected("npm", "2.0.0", c["ranges"]))
        self.assertTrue(is_affected("npm", "2.9.3-beta.1", c["ranges"]))
        self.assertFalse(is_affected("npm", "2.9.3", c["ranges"]))

    def test_ghsa_last_affected_and_exact(self):
        c = ghsa_range_to_canonical(">= 2.1.0, <= 2.2.12")
        self.assertTrue(is_affected("Go", "2.2.12", c["ranges"]))
        self.assertFalse(is_affected("Go", "2.2.13", c["ranges"]))
        c = ghsa_range_to_canonical("= 99.0.0")
        self.assertEqual(c["versions"], ["99.0.0"])
        self.assertTrue(is_affected("npm", "99.0.0", c["ranges"], c["versions"]))
        self.assertFalse(is_affected("npm", "1.0.0", c["ranges"], c["versions"]))

    def test_osv_events(self):
        ranges, unsupported = osv_ranges_to_canonical([
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.0"},
                                             {"introduced": "2.0.0"}, {"last_affected": "2.0.5"}]},
            {"type": "GIT", "events": [{"introduced": "abc"}]},
        ])
        self.assertEqual(unsupported, ["GIT"])
        self.assertTrue(is_affected("PyPI", "1.1", ranges))
        self.assertFalse(is_affected("PyPI", "1.5", ranges))
        self.assertTrue(is_affected("PyPI", "2.0.5", ranges))
        self.assertFalse(is_affected("PyPI", "2.0.6", ranges))

    def test_osv_open_ended_malware(self):
        ranges, _ = osv_ranges_to_canonical([{"type": "SEMVER", "events": [{"introduced": "0"}]}])
        self.assertTrue(is_affected("npm", "123.4.5", ranges))

    def test_node_ranges(self):
        vuln = node_range_to_canonical("22.x || 24.x || 26.x")
        patched = node_range_to_canonical("^22.23.4 || ^24.22.1 || ^26.12.1")
        def affected(v):
            return is_affected(None, v, vuln) and not is_affected(None, v, patched)
        self.assertTrue(affected("24.22.0"))
        self.assertFalse(affected("24.22.1"))
        self.assertFalse(affected("20.19.0"))

    def test_unparseable_version_is_not_silently_affected(self):
        self.assertFalse(is_affected("npm", "1.0.0", [{"introduced": "zzz", "fixed": "yyy"}]))


if __name__ == "__main__":
    unittest.main()
