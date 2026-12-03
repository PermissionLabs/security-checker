"""Change tracking: new / resolved / changed / unchanged with causes."""
import copy
import json
import os
import shutil
import tempfile
import unittest
from datetime import date

import _feed

import local_check

TODAY = date(2026, 12, 3)


def lock(td, version):
    with open(os.path.join(td, "package-lock.json"), "w") as f:
        json.dump({"lockfileVersion": 3, "packages": {"node_modules/scfx-http": {"version": version}}}, f)


def check(items, projects, prev=None, today=TODAY, machine=False, runtimes=_feed.RUNTIMES):
    return local_check.check([_feed.feed(items, runtimes)], machine_scope=machine,
                             machine_inventory=_feed.MACHINE if machine else None, projects=projects,
                             today=today, now="2026-12-03T12:00:00Z", prev_snapshot=prev)


def codes(rep, change):
    return {(e["package"], e["project"], c["code"]) for e in rep["changes"]["entries"] if e["change"] == change
            for c in e["causes"]}


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp()
        self.web = os.path.join(self.td, "web")
        os.makedirs(self.web)
        lock(self.web, "1.2.3")
        self.items = _feed.base_items()
        self.projects = [("web", self.web)]

    def tearDown(self):
        shutil.rmtree(self.td)

    def test_first_run_not_compared(self):
        rep, _, _, _ = check(self.items, self.projects)
        self.assertFalse(rep["changes"]["compared"])

    def test_same_input_empty_diff(self):
        _, _, s1, _ = check(self.items, self.projects, machine=True)
        rep, md, _, _ = check(self.items, self.projects, prev=s1, machine=True)
        c = rep["changes"]["counts"]
        self.assertEqual((c["new"], c["resolved"], c["changed"]), (0, 0, 0))
        self.assertEqual(c["unchanged"], len(rep["findings"]))
        self.assertIn("No changes.", md)

    def test_new_advisory(self):
        _, _, s1, _ = check(self.items, self.projects)
        items = self.items + [_feed.item("GHSA-scfx-http-0002", "npm", "scfx-http", [{"introduced": "0", "fixed": "9.0.0"}])]
        rep, _, _, _ = check(items, self.projects, prev=s1)
        self.assertEqual(codes(rep, "new"), {("scfx-http", "web", "advisory_added")})

    def test_installed_version_changed_still_vulnerable(self):
        _, _, s1, _ = check(self.items, self.projects)
        lock(self.web, "1.2.4")
        rep, _, _, _ = check(self.items, self.projects, prev=s1)
        e = [e for e in rep["changes"]["entries"] if e["change"] == "changed"]
        self.assertEqual(len(e), 1)
        self.assertEqual(e[0]["causes"][0]["code"], "version_changed")
        self.assertIn("1.2.3→1.2.4", e[0]["causes"][0]["text"])

    def test_upgrade_resolves(self):
        _, _, s1, _ = check(self.items, self.projects)
        lock(self.web, "1.2.5")
        rep, _, _, _ = check(self.items, self.projects, prev=s1)
        self.assertEqual(codes(rep, "resolved"), {("scfx-http", "web", "version_changed")})

    def test_project_added_and_removed(self):
        other = os.path.join(self.td, "api")
        os.makedirs(other)
        lock(other, "1.0.0")
        _, _, s1, _ = check(self.items, self.projects)
        rep, _, s2, _ = check(self.items, self.projects + [("api", other)], prev=s1)
        self.assertEqual(codes(rep, "new"), {("scfx-http", "api", "project_added")})
        rep, _, _, _ = check(self.items, [("api", other)], prev=s2)
        # A project that leaves the scope is "out of scope", never "resolved".
        self.assertEqual(codes(rep, "resolved"), set())
        self.assertEqual(codes(rep, "out-of-scope"), {("scfx-http", "web", "out_of_scope")})
        self.assertEqual(rep["changes"]["counts"]["out_of_scope"], 1)

    def test_advisory_content_changed(self):
        _, _, s1, _ = check(self.items, self.projects)
        items = copy.deepcopy(self.items)
        for it in items:
            if it["id"] == "GHSA-scfx-http-0001":
                it["kev"] = {"listed": True}
                it["priority"] = "urgent"
                it["affected"][0]["ranges"][0]["fixed"] = "1.2.6"
        rep, _, _, _ = check(items, self.projects, prev=s1)
        e = [e for e in rep["changes"]["entries"] if e["change"] == "changed"][0]
        self.assertEqual(e["causes"][0]["code"], "advisory_changed")
        for part in ("fixed 1.2.5→1.2.6", "added to KEV", "priority high→urgent"):
            self.assertIn(part, e["causes"][0]["text"])

    def test_advisory_removed(self):
        _, _, s1, _ = check(self.items, self.projects)
        items = [it for it in self.items if it["id"] != "GHSA-scfx-http-0001"]
        rep, _, _, _ = check(items, self.projects, prev=s1)
        self.assertEqual(codes(rep, "resolved"), {("scfx-http", "web", "advisory_removed")})

    def test_runtime_eol_reached(self):
        with open(os.path.join(self.web, ".python-version"), "w") as f:
            f.write("3.12.1\n")
        _, _, s1, _ = check(self.items, self.projects, today=date(2026, 12, 1))
        rep, _, _, _ = check(self.items, self.projects, prev=s1, today=date(2026, 12, 3))
        self.assertIn(("python", "web", "eol_reached"), codes(rep, "new"))
        self.assertIn(("python", "web", "eol_reached"), codes(rep, "resolved"))  # outdated -> eol

    def test_runtime_data_changed(self):
        with open(os.path.join(self.web, ".python-version"), "w") as f:
            f.write("3.13.1\n")
        _, _, s1, _ = check(self.items, self.projects)
        rt = copy.deepcopy(_feed.RUNTIMES)
        rt["products"]["python"]["cycles"][0]["latest"] = "3.13.2"
        rep, _, _, _ = check(self.items, self.projects, prev=s1, runtimes=rt)
        e = [e for e in rep["changes"]["entries"] if e["package"] == "python"]
        self.assertEqual(e[0]["causes"][0]["code"], "runtime_data_changed")
        self.assertIn("3.13.1→3.13.2", e[0]["causes"][0]["text"])

    def test_change_lines_group_locations(self):
        other = os.path.join(self.td, "api")
        os.makedirs(other)
        lock(other, "1.0.0")
        projects = self.projects + [("api", other)]
        _, _, s1, _ = check(self.items, projects)
        items = self.items + [_feed.item("GHSA-scfx-http-0003", "npm", "scfx-http", [{"introduced": "0", "fixed": "9.0.0"}])]
        rep, md, _, _ = check(items, projects, prev=s1)
        lines = [l for l in md.splitlines() if l.startswith("- [new]")]
        self.assertEqual(len(lines), 1)
        self.assertIn("project:api, project:web", lines[0])
        self.assertIn("new advisory added to the feed", lines[0])


class StateStorageTests(unittest.TestCase):
    def test_cli_second_run_diff_empty_and_state_outside_repo(self):
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as td:
            fp = os.path.join(td, "feed.json")
            with open(fp, "w", encoding="utf-8") as f:
                json.dump(_feed.feed(), f)
            state = os.path.join(td, "state")
            base = ["--unverified-dev-input", fp, "--no-machine", "--state-dir", state, "--today", "2026-12-03",
                    "--project", "web=" + os.path.join(_feed.FIXTURES, "js-npm")]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(local_check.main(base + ["--now", "2026-12-03T10:00:00Z"]), 0)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(local_check.main(base + ["--now", "2026-12-03T11:00:00Z"]), 0)
            summary = json.loads(out.getvalue().splitlines()[0])
            self.assertEqual({k: summary["changes"][k] for k in ("new", "resolved", "changed")},
                             {"new": 0, "resolved": 0, "changed": 0})
            runs = sorted(os.listdir(os.path.join(state, "runs", "2026-12-03")))
            self.assertEqual(runs, ["T100000Z", "T110000Z"])
            with open(os.path.join(state, "runs", "2026-12-03", "T110000Z", "report.json")) as f:
                self.assertEqual(json.load(f)["header"]["previous_run"], "2026-12-03T10:00:00Z")
        # refuses a state dir inside the repository
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = local_check.main(["--cache-only", "--no-machine", "--state-dir",
                                   os.path.join(_feed.ROOT, "tmp-state-should-not-exist")])
        self.assertEqual(rc, 2)
        self.assertFalse(os.path.exists(os.path.join(_feed.ROOT, "tmp-state-should-not-exist")))


if __name__ == "__main__":
    unittest.main()
