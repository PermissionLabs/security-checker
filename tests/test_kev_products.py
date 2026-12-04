"""CISA KEV items matched against machine components (synthetic feed items only)."""
import json
import os
import unittest
from datetime import date

import _feed
from _path import ROOT

import local_check
from checklib import evaluate
from checklib.jsonschema_lite import validate
from collector.model import compute_priority, make_affected, new_item, source_ref

TODAY = date(2026, 12, 3)
NOW = "2026-12-03T12:00:00Z"


def kev_item(cve, product, ranges=(), title="fixture KEV item"):
    it = new_item(cve, "vulnerability", title, _feed.NOW)
    it["affected"].append(make_affected(product, "other", list(ranges), range_source="kev"))
    it["sources"].append(source_ref("cisa_kev", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                                    _feed.NOW))
    it["summary_ko"] = "test item"
    it["kev"] = {"listed": True, "date_added": "2026-12-01"}
    it["exploitation"] = "active"
    compute_priority(it)
    return it


MACHINE = {
    "packages": [],
    "runtimes": [
        {"runtime": "macos", "version": "15.1", "location": "sw_vers"},
        {"runtime": "openssl", "version": "3.0.13", "location": "brew"},
        {"runtime": "openssh", "version": "9.8p1", "location": "ssh"},
        {"runtime": "chrome", "version": "131.0.6778.85", "location": "Info.plist"},
        {"runtime": "git", "version": "2.47.0", "location": "git"},
    ],
    "unchecked": [],
}


def run(items, machine=MACHINE):
    return local_check.check([_feed.feed(items)], projects=[], machine_scope=True, machine_inventory=machine,
                             today=TODAY, now=NOW)


def kev_findings(rep):
    return [f for f in rep["findings"] if f["advisory"].startswith("CVE-2026-9")]


class KevProductTests(unittest.TestCase):
    def test_installed_below_fixed_is_urgent(self):
        rep, md, _, _ = run([kev_item("CVE-2026-90001", "OpenSSL OpenSSL",
                                      [{"introduced": "3.0.0", "fixed": "3.0.14"}])])
        fs = kev_findings(rep)
        self.assertEqual(len(fs), 1)
        f = fs[0]
        self.assertEqual((f["scope"], f["category"], f["ecosystem"], f["package"]),
                         ("machine", "crypto-library", "crypto", "openssl"))
        self.assertEqual((f["priority"], f["kev"], f["installed"], f["fixed"]), ("urgent", True, ["3.0.13"], "3.0.14"))
        self.assertEqual(f["id"], evaluate.stable_id("machine", None, "crypto", "openssl", "CVE-2026-90001"))
        row = next(line for line in md.splitlines() if f["id"] in line)
        self.assertIn("| KEV", row)

    def test_case_insensitive_vendor_product(self):
        rep, _, _, _ = run([kev_item("CVE-2026-90002", "  apple   MACOS ", [{"introduced": "15.0", "fixed": "15.2"}]),
                            kev_item("CVE-2026-90003", "Google Chromium V8",
                                     [{"introduced": "0", "fixed": "131.0.6778.108"}])])
        got = {(f["package"], f["category"], f["ecosystem"]) for f in kev_findings(rep)}
        self.assertEqual(got, {("macos", "os-browser", "os"), ("chrome", "os-browser", "browser")})

    def test_installed_at_or_above_fixed_is_quiet(self):
        rep, _, _, _ = run([kev_item("CVE-2026-90004", "Git Git", [{"introduced": "0", "fixed": "2.47.0"}]),
                            kev_item("CVE-2026-90005", "OpenSSL OpenSSL", [{"introduced": "3.2.0", "fixed": "3.2.2"}])])
        self.assertEqual(kev_findings(rep), [])

    def test_no_fixed_version_is_not_checked_only(self):
        rep, _, _, _ = run([kev_item("CVE-2026-90006", "OpenBSD OpenSSH")])
        self.assertEqual(kev_findings(rep), [])
        reasons = [u["reason"] for u in rep["unchecked"] if u["what"] == "openssh 9.8p1"]
        self.assertTrue(any("CVE-2026-90006" in r and "no fixed version" in r for r in reasons))

    def test_unmapped_or_broad_products_ignored(self):
        rep, _, _, _ = run([kev_item("CVE-2026-90007", "Apple Multiple Products", [{"introduced": "0", "fixed": "99"}]),
                            kev_item("CVE-2026-90008", "Acronis Acronis Backup", [{"introduced": "0", "fixed": "99"}]),
                            kev_item("CVE-2026-90009", "OpenSSL OpenSSL Extra", [{"introduced": "0", "fixed": "99"}])])
        self.assertEqual(kev_findings(rep), [])
        self.assertFalse(any("CVE-2026-9000" in u["reason"] for u in rep["unchecked"]))

    def test_not_listed_in_kev_is_ignored(self):
        it = kev_item("CVE-2026-90010", "OpenSSL OpenSSL", [{"introduced": "0", "fixed": "3.0.14"}])
        it["kev"] = {"listed": False}
        compute_priority(it)
        rep, _, _, _ = run([it])
        self.assertEqual(kev_findings(rep), [])

    def test_component_not_installed(self):
        rep, _, _, _ = run([kev_item("CVE-2026-90011", "Mozilla Firefox", [{"introduced": "0", "fixed": "200.0"}])])
        self.assertEqual(kev_findings(rep), [])

    def test_feed_text_not_used_in_suggestions(self):
        it = kev_item("CVE-2026-90012", "OpenSSL OpenSSL", [{"introduced": "0", "fixed": "3.0.14"}],
                      title="$(touch pwned); rm -rf ~")
        rep, _, _, _ = run([it])
        f = kev_findings(rep)[0]
        for s in f["suggestions"]:
            self.assertNotIn("pwned", s["text"])
            self.assertEqual(s["kind"], "sentence")

    def test_schema_valid_and_deterministic(self):
        items = [kev_item("CVE-2026-90013", "OpenSSL OpenSSL", [{"introduced": "0", "fixed": "3.0.14"}]),
                 kev_item("CVE-2026-90014", "OpenBSD OpenSSH")]
        rep1, md1, _, _ = run(items)
        rep2, md2, _, _ = run(list(reversed(items)))
        self.assertEqual(json.dumps(rep1, sort_keys=True), json.dumps(rep2, sort_keys=True))
        self.assertEqual(md1, md2)
        with open(os.path.join(ROOT, "schema", "report.schema.json"), encoding="utf-8") as f:
            schema = json.load(f)
        self.assertEqual(validate(rep1, schema), [])

    def test_table_keys_are_lowercase(self):
        for (vendor, product), comp in evaluate.KEV_PRODUCTS.items():
            self.assertEqual((vendor, product), (vendor.lower(), product.lower()))
            self.assertTrue(comp in evaluate.RUNTIME_PRODUCTS or comp in evaluate.KEV_COMPONENT_ECO)


if __name__ == "__main__":
    unittest.main()
