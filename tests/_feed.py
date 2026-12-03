"""Synthetic, schema-valid feeds for skill tests (fake package names only)."""
import copy
from datetime import datetime, timezone

from _path import ROOT  # noqa: F401

from collector.model import attach_templates, compute_priority, make_affected, new_item, source_ref
from collector.run import NOTICE

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
FIXTURES = __import__("os").path.join(ROOT, "tests", "fixtures", "projects")


def item(iid, eco, product, ranges, *, itype="vulnerability", aliases=(), level="high", kev=False, cvss=None,
         versions=()):
    it = new_item(iid, itype, f"fixture advisory for {product}", NOW)
    it["aliases"] = list(aliases)
    it["affected"].append(make_affected(product, eco, ranges, list(versions), None, "osv"))
    it["sources"].append(source_ref("osv", f"https://osv.dev/vulnerability/{iid}", NOW))
    it["summary_ko"] = "test item"
    it["severity"]["level"] = level
    if cvss is not None:
        it["severity"]["cvss"] = {"score": cvss, "vector": None, "source": "test"}
    if kev:
        it["kev"] = {"listed": True, "date_added": "2026-12-01"}
    attach_templates(it)
    compute_priority(it)
    return it


def cycle(c, eol, latest, lts=False):
    return {"cycle": c, "release_date": None, "eol": eol, "latest": latest, "latest_date": None, "lts": lts,
            "maintained": eol is False}


RUNTIMES = {
    "source_id": "endoflife_date", "fetched_at": "2026-12-02T00:00:00Z",
    "products": {
        "python": {"product": "python", "url": "https://endoflife.date/python", "cycles": [
            cycle("3.13", "2029-10-31", "3.13.1"), cycle("3.12", "2026-12-02", "3.12.9"),
            cycle("3.8", "2024-10-07", "3.8.20")]},
        "nodejs": {"product": "nodejs", "url": "https://endoflife.date/nodejs", "cycles": [
            cycle("22", "2027-04-30", "22.12.0", lts=True), cycle("16", "2023-09-11", "16.20.2", lts=True)]},
        "go": {"product": "go", "url": "https://endoflife.date/go", "cycles": [
            cycle("1.23", False, "1.23.4"), cycle("1.21", "2024-08-13", "1.21.13")]},
        "ruby": {"product": "ruby", "url": "https://endoflife.date/ruby", "cycles": [
            cycle("3.3", "2027-03-31", "3.3.6"), cycle("2.7", "2023-03-31", "2.7.8")]},
        "rust": {"product": "rust", "url": "https://endoflife.date/rust", "cycles": [
            cycle("1.83", False, "1.83.0"), cycle("1.70", True, "1.70.0")]},
        "eclipse-temurin": {"product": "eclipse-temurin", "url": "https://endoflife.date/eclipse-temurin", "cycles": [
            cycle("21", "2029-12-31", "21.0.5+11", lts=True), cycle("17", "2027-10-31", "17.0.13+11", lts=True)]},
        "openssl": {"product": "openssl", "url": "https://endoflife.date/openssl", "cycles": [
            cycle("3.4", "2027-10-22", "3.4.0"), cycle("3.0", "2026-09-07", "3.0.15", lts=True)]},
        "macos": {"product": "macos", "url": "https://endoflife.date/macos", "cycles": [
            cycle("15", False, "15.2"), cycle("13", True, "13.7.2")]},
    },
}


def base_items():
    return [
        item("MAL-2026-100", "npm", "scfx-typo-squat", [{"introduced": "0"}], itype="malware", level="critical"),
        item("GHSA-scfx-http-0001", "npm", "scfx-http", [{"introduced": "0", "fixed": "1.2.5"}],
             aliases=["CVE-2026-50001"], cvss=9.1),
        item("GHSA-scfx-ckit-0001", "npm", "@scfx/crypto-kit", [{"introduced": "2.0.0", "fixed": "2.0.2"}], level="moderate"),
        item("PYSEC-2026-1", "PyPI", "scfx-requests", [{"introduced": "0", "fixed": "2.0.1"}], level="moderate"),
        item("GO-2026-1", "Go", "example.com/scfx/netlib", [{"introduced": "1.0.0", "fixed": "1.4.1"}], kev=True),
        item("RUSTSEC-2026-1", "crates.io", "scfx-tls", [{"introduced": "0", "fixed": "0.21.1"}], level="low"),
        item("GHSA-scfx-jcor-0001", "Maven", "com.example.scfx:scfx-core", [{"introduced": "0", "fixed": "2.3.2"}]),
        item("GHSA-scfx-rack-0001", "RubyGems", "scfx-rack", [{"introduced": "0", "fixed": "2.2.4"}]),
        item("GHSA-scfx-hcli-0001", "Packagist", "scfx/http-client", [{"introduced": "0", "fixed": "5.4.1"}]),
        item("GHSA-scfx-forg-0001", "npm", "node-forge", [{"introduced": "0", "fixed": "1.3.0"}]),
    ]


def hostile_items():
    return [
        item("MAL-2026-201", "npm", "scfx-ok; touch pwned", [{"introduced": "0"}], itype="malware"),
        item("MAL-2026-202", "npm", "$(id)", [{"introduced": "0"}], itype="malware"),
        item("MAL-2026-203", "npm", "--registry=https://evil.example.com", [{"introduced": "0"}], itype="malware"),
        item("GHSA-scfx-host-0001", "Packagist", "scfx/x; rm -rf ~", [{"introduced": "0", "fixed": "1.0.1"}]),
        item("RUSTSEC-2026-9", "crates.io", "scfx$(id)", [{"introduced": "0", "fixed": "1.0.1"}]),
    ]


def feed(items=None, runtimes=RUNTIMES, feed_date="2026-12-03"):
    doc = {"schema_version": "1.1", "feed_date": feed_date, "generated_at": "2026-12-03T12:00:00Z",
           "generator": {"name": "security-checker", "version": "0.1.0"},
           "window": {"start": "2026-12-02T00:00:00Z", "end": "2026-12-03T12:00:00Z"},
           "source_status": [], "items": items if items is not None else base_items(), "signals": [],
           "reference": {"macos": {"versions": ["15.2", "15.1", "14.7.2"], "source_id": "apple_gdmf"}},
           "notice": NOTICE}
    if runtimes:
        doc["runtimes"] = copy.deepcopy(runtimes)
    return doc


def advisories(items=None, runtimes=RUNTIMES, feed_date="2026-12-03"):
    f = feed(items, runtimes, feed_date)
    doc = {"schema_version": "1.1", "kind": "advisories", "repo": "PermissionLabs/security-checker",
           "tag": "v" + feed_date.replace("-", "."), "feed_date": feed_date, "generated_at": f["generated_at"],
           "items": f["items"], "reference": f["reference"], "notice": "n"}
    if runtimes:
        doc["runtimes"] = f["runtimes"]
    return doc


MACHINE = {
    "packages": [
        {"ecosystem": "npm", "name": "scfx-typo-squat", "version": "1.0.0", "location": "npm -g", "direct": True},
        {"ecosystem": "npm", "name": "node-forge", "version": "1.2.1", "location": "npm -g", "direct": True},
        {"ecosystem": "PyPI", "name": "scfx_requests", "version": "2.0.0", "location": "pip (user)", "direct": True},
    ],
    "runtimes": [
        {"runtime": "python", "version": "3.13.0", "location": "python3"},
        {"runtime": "macos", "version": "15.1", "location": "sw_vers"},
        {"runtime": "openssl", "version": "3.0.13", "location": "brew"},
        {"runtime": "openssh", "version": "9.8p1", "location": "ssh"},
    ],
    "unchecked": [{"what": "deno", "reason": "not installed or failed to run"}],
}
