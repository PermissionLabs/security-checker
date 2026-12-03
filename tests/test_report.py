"""Scope classification, categories, stable IDs, deterministic output, schema."""
import filecmp
import json
import os
import tempfile
import unittest
from datetime import date

import _feed
from _path import ROOT

import local_check
from checklib import evaluate
from checklib import report as reportlib
from checklib.jsonschema_lite import validate

TODAY = date(2026, 12, 3)
NOW = "2026-12-03T12:00:00Z"
PROJECTS = ["go-mod", "hostile", "java-gradle", "java-maven", "js-npm", "php", "py-uv", "ruby", "rust"]


def run(items=None, projects=PROJECTS, machine=True, **kw):
    projs = [(p, os.path.join(_feed.FIXTURES, p)) for p in projects]
    kw.setdefault("today", TODAY)
    kw.setdefault("now", NOW)
    return local_check.check([_feed.feed(items if items is not None else _feed.base_items() + _feed.hostile_items())],
                             projects=projs, machine_scope=machine,
                             machine_inventory=_feed.MACHINE if machine else None, **kw)


def find(rep, **kv):
    return [f for f in rep["findings"] if all(f.get(k) == v for k, v in kv.items())]


class ScopeAndCategoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rep, cls.md, _, _ = run()

    def test_machine_and_project_scopes(self):
        m = find(self.rep, package="scfx-typo-squat", scope="machine")
        p = find(self.rep, package="scfx-typo-squat", scope="project")
        self.assertEqual(len(m), 1)
        self.assertIsNone(m[0]["project"])
        self.assertEqual([f["project"] for f in p], ["js-npm"])
        self.assertNotEqual(m[0]["id"], p[0]["id"])
        for f in self.rep["findings"]:
            self.assertEqual(f["project"] is None, f["scope"] == "machine")

    def test_one_action_line_for_package_in_several_places(self):
        acts = [a for a in self.rep["actions"] if a["package"] == "scfx-typo-squat"]
        self.assertEqual(len(acts), 1)
        self.assertEqual(acts[0]["where"], ["machine(npm -g)", "project:js-npm(package-lock.json)"])

    def test_categories(self):
        cat = lambda **kv: {f["category"] for f in find(self.rep, **kv)}  # noqa: E731
        self.assertEqual(cat(package="scfx-typo-squat"), {"malicious-package"})
        self.assertEqual(cat(package="scfx-http"), {"dependency-vuln"})
        self.assertEqual(cat(package="node-forge"), {"crypto-library"})  # from data/crypto_packages.json
        self.assertEqual(cat(package="openssl"), {"crypto-library"})    # machine crypto lib EOL
        self.assertEqual(cat(package="python", scope="project"), {"runtime-eol"})
        self.assertEqual(cat(package="python", scope="machine"), {"runtime-outdated"})
        self.assertEqual(cat(package="macos"), {"os-browser"})
        self.assertEqual(cat(package="scfx-org/scfx-action"), {"config"})
        self.assertEqual(set(evaluate.CATEGORIES) - {f["category"] for f in self.rep["findings"]}, set())

    def test_project_runtime_pins(self):
        self.assertEqual(find(self.rep, package="node", project="js-npm")[0]["advisory"], "runtime-eol")
        self.assertEqual(find(self.rep, package="go", project="go-mod")[0]["advisory"], "runtime-eol")
        self.assertEqual(find(self.rep, package="ruby", project="ruby")[0]["advisory"], "runtime-eol")
        self.assertEqual(find(self.rep, package="java", project="java-gradle")[0]["advisory"], "runtime-outdated")

    def test_fields_and_kev_priority(self):
        f = find(self.rep, package="example.com/scfx/netlib")[0]
        self.assertTrue(f["kev"])
        self.assertEqual(f["priority"], "urgent")
        self.assertEqual((f["installed"], f["fixed"], f["ecosystem"]), (["1.4.0"], "1.4.1", "Go"))
        self.assertEqual(f["advisories"], ["GO-2026-1"])
        h = find(self.rep, package="scfx-http", project="js-npm")[0]
        self.assertEqual(h["advisory"], "CVE-2026-50001")  # canonical id prefers CVE
        self.assertIn("GHSA-scfx-http-0001", h["advisories"])

    def test_unchecked_lists_missing_data(self):
        whats = {(u["scope"], u["what"]) for u in self.rep["unchecked"]}
        self.assertIn(("machine", "openssh 9.8p1"), whats)
        self.assertIn(("project", "pom.xml"), whats)

    def test_schema_valid(self):
        with open(os.path.join(ROOT, "schema", "report.schema.json"), encoding="utf-8") as f:
            schema = json.load(f)
        self.assertEqual(validate(self.rep, schema), [])

    def test_md_section_order_fixed(self):
        heads = ["## Summary", "## Changes", "## Machine", "## Project", "## Fixes", "## Not checked"]
        pos = [self.md.index(h) for h in heads]
        self.assertEqual(pos, sorted(pos))
        self.assertEqual(sum(line.startswith("## ") for line in self.md.splitlines()), len(heads))

    def test_md_only_one_timestamp(self):
        self.assertEqual(self.md.count(NOW), 1)
        body = reportlib.dumps({k: v for k, v in self.rep.items() if k != "header"})
        self.assertNotRegex(body, r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}")


class StableIdTests(unittest.TestCase):
    def test_version_not_in_id(self):
        a = evaluate.stable_id("project", "web", "npm", "scfx-http", "CVE-2026-50001")
        self.assertRegex(a, r"^SC-[0-9a-f]{12}$")
        self.assertEqual(a, evaluate.stable_id("project", "web", "npm", "scfx-http", "CVE-2026-50001"))
        self.assertNotEqual(a, evaluate.stable_id("project", "api", "npm", "scfx-http", "CVE-2026-50001"))
        self.assertNotEqual(a, evaluate.stable_id("machine", None, "npm", "scfx-http", "CVE-2026-50001"))
        self.assertNotEqual(a, evaluate.stable_id("project", "web", "npm", "scfx-http", "CVE-2026-50002"))

    def test_name_normalization_in_id(self):
        self.assertEqual(evaluate.stable_id("machine", None, "PyPI", "Scfx_Requests", "X-1"),
                         evaluate.stable_id("machine", None, "pypi", "scfx-requests", "X-1"))

    def test_same_id_when_installed_version_changes(self):
        with tempfile.TemporaryDirectory() as td:
            lock = {"lockfileVersion": 3, "packages": {"node_modules/scfx-http": {"version": "1.2.3"}}}
            with open(os.path.join(td, "package-lock.json"), "w") as f:
                json.dump(lock, f)
            items = _feed.base_items()
            r1, *_ = local_check.check([_feed.feed(items)], machine_scope=False, projects=[("web", td)], today=TODAY)
            lock["packages"]["node_modules/scfx-http"]["version"] = "1.2.4"
            with open(os.path.join(td, "package-lock.json"), "w") as f:
                json.dump(lock, f)
            r2, *_ = local_check.check([_feed.feed(items)], machine_scope=False, projects=[("web", td)], today=TODAY)
        self.assertEqual([f["id"] for f in r1["findings"]], [f["id"] for f in r2["findings"]])
        self.assertNotEqual(r1["findings"][0]["installed"], r2["findings"][0]["installed"])

    def test_alias_does_not_change_id_once_seen(self):
        items = _feed.base_items()
        r1, _, snap, _ = run(items, projects=["js-npm"], machine=False)
        items2 = _feed.base_items()
        for it in items2:
            if it["id"] == "GHSA-scfx-http-0001":
                it["aliases"] = ["CVE-2026-50001", "BIT-2026-0001", "AAA-2026-0001"]
        r2, *_ = run(items2, projects=["js-npm"], machine=False, prev_snapshot=snap)
        self.assertEqual({f["id"] for f in r1["findings"]}, {f["id"] for f in r2["findings"]})


class DeterminismTests(unittest.TestCase):
    def test_same_input_same_bytes(self):
        r1, md1, s1, _ = run()
        r2, md2, s2, _ = run()
        self.assertEqual(reportlib.dumps(r1), reportlib.dumps(r2))
        self.assertEqual(md1, md2)
        self.assertEqual(json.dumps(s1, sort_keys=True), json.dumps(s2, sort_keys=True))

    def test_project_order_does_not_matter(self):
        a = local_check.resolve_projects([os.path.join(_feed.FIXTURES, p) for p in PROJECTS])
        b = local_check.resolve_projects([os.path.join(_feed.FIXTURES, p) for p in reversed(PROJECTS)])
        self.assertEqual(a, b)

    def test_cli_twice_byte_identical(self):
        feed_doc = _feed.feed(_feed.base_items() + _feed.hostile_items())
        outs = []
        with tempfile.TemporaryDirectory() as td:
            fp = os.path.join(td, "feed.json")
            with open(fp, "w", encoding="utf-8") as f:
                json.dump(feed_doc, f)
            for n in range(2):
                state = os.path.join(td, f"state{n}")
                args = ["--unverified-dev-input", fp, "--no-machine", "--state-dir", state, "--today", "2026-12-03",
                        "--now", NOW, "--scan-root", _feed.FIXTURES, "--scan-depth", "1"]
                with open(os.devnull, "w") as dn:
                    import contextlib
                    with contextlib.redirect_stdout(dn):
                        self.assertEqual(local_check.main(args), 0)
                run_dir = os.path.join(state, "runs", "2026-12-03", "T120000Z")
                with open(os.path.join(run_dir, "report.json"), "rb") as f1, \
                        open(os.path.join(run_dir, "report.md"), "rb") as f2:
                    outs.append((f1.read(), f2.read()))
        self.assertEqual(outs[0], outs[1])
        rep = json.loads(outs[0][0])
        self.assertIn("js-npm", rep["scope"]["projects"])
        self.assertFalse(any(os.sep + "fixtures" in p for p in rep["scope"]["projects"]))
        self.assertNotIn(_feed.FIXTURES.encode(), outs[0][0] + outs[0][1])  # no absolute paths

    def test_skill_report_schema_copy_identical(self):
        self.assertTrue(filecmp.cmp(os.path.join(ROOT, "schema", "report.schema.json"),
                                    os.path.join(ROOT, "skills", "security-checker", "schema", "report.schema.json"),
                                    shallow=False))


if __name__ == "__main__":
    unittest.main()
