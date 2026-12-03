"""Saved project list: setup.py, config validation, and how local_check uses it."""
import builtins
import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from unittest import mock

import _feed  # noqa: F401  (sets sys.path)

import local_check
import setup as setuplib
from checklib import config as configlib


def write(path, text="{}"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def npm_lock(folder, version="1.2.3"):
    write(os.path.join(folder, "package-lock.json"),
          json.dumps({"lockfileVersion": 3, "packages": {"node_modules/scfx-http": {"version": version}}}))


class Base(unittest.TestCase):
    def setUp(self):
        self.td = os.path.realpath(tempfile.mkdtemp())
        self.home = os.path.join(self.td, "home")
        self.state = os.path.join(self.td, "state")
        os.makedirs(self.home)
        env = mock.patch.dict(os.environ, {"SECURITY_CHECKER_STATE_DIR": self.state})
        env.start()
        self.addCleanup(env.stop)

    def tearDown(self):
        shutil.rmtree(self.td)

    def setup(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = setuplib.main(list(argv), home=self.home, out=out)
        return rc, out.getvalue(), err.getvalue()

    def config(self):
        with open(configlib.config_path(self.state), encoding="utf-8") as f:
            return json.load(f)

    def folder(self, *parts):
        p = os.path.join(self.home, *parts)
        os.makedirs(p, exist_ok=True)
        return p


# --------------------------------------------------------------------------
# setup.py --add / --remove / --list / --add-root / --remove-root
# --------------------------------------------------------------------------
class SetupEditTests(Base):
    def test_add_list_remove(self):
        web, api = self.folder("Developer", "web"), self.folder("code", "api")
        rc, out, _ = self.setup("--add", web, "--add", api + "/")
        self.assertEqual(rc, 0)
        self.assertIn("Added web (~/Developer/web).", out)
        cfg = self.config()
        self.assertEqual(cfg["schema_version"], 1)
        self.assertEqual(cfg["projects"], [{"name": "api", "path": api}, {"name": "web", "path": web}])
        self.assertTrue(all(os.path.isabs(p["path"]) for p in cfg["projects"]))
        # re-adding the same folder (other spelling) does not duplicate it
        rc, out, _ = self.setup("--add", os.path.join(web, "..", "web"))
        self.assertIn("Already in the list", out)
        self.assertEqual(len(self.config()["projects"]), 2)
        rc, out, _ = self.setup("--list")
        self.assertIn("1. api  ~/code/api", out)  # names are padded to the longest ("api"/"web")
        self.assertIn("2. web  ~/Developer/web", out)
        rc, out, _ = self.setup("--list", "--json")
        self.assertEqual([p["name"] for p in json.loads(out)["projects"]], ["api", "web"])
        self.assertEqual(self.setup("--remove", "api")[0], 0)        # by name
        self.assertEqual(self.setup("--remove", web)[0], 0)          # by path
        self.assertEqual(self.config()["projects"], [])
        rc, _, err = self.setup("--remove", "nope")
        self.assertEqual(rc, 2)
        self.assertIn("not in the saved project list", err)

    def test_names(self):
        a, b = self.folder("Developer", "app"), self.folder("work", "app")
        self.setup("--add", a, "--add", b)
        self.assertEqual(sorted(p["name"] for p in self.config()["projects"]), ["app", "app-2"])
        c = self.folder("x", "My App!")
        self.setup("--add", c, "--name", "shop")
        self.assertIn({"name": "shop", "path": c}, self.config()["projects"])
        self.assertEqual(self.setup("--add", self.folder("y"), "--name", "shop")[0], 2)    # name taken
        self.assertEqual(self.setup("--add", self.folder("z"), "--name", "../evil")[0], 2)  # invalid name
        self.assertEqual(self.setup("--add", a, "--add", b, "--name", "x")[0], 2)          # --name needs one --add
        self.setup("--add", c, "--name", "store")                                          # rename
        self.assertIn({"name": "store", "path": c}, self.config()["projects"])

    def test_add_rejects_bad_paths(self):
        f = os.path.join(self.home, "file.txt")
        write(f)
        os.makedirs(self.state)
        inside = os.path.join(self.state, "runs")
        os.makedirs(inside)
        for bad in (os.path.join(self.home, "missing"), f, self.state, inside, self.td):
            rc, _, err = self.setup("--add", bad)
            self.assertEqual(rc, 2, bad)
            self.assertTrue(err.startswith("setup: "))
        for bad in (self.state, inside):
            self.assertEqual(self.setup("--add-root", bad)[0], 2)
        self.assertFalse(os.path.exists(configlib.config_path(self.state)))

    def test_roots(self):
        work = self.folder("work")
        self.assertEqual(self.setup("--add-root", work, "--depth", "3")[0], 0)
        self.assertEqual(self.config()["scan_roots"], [{"path": work, "depth": 3}])
        self.setup("--add-root", work)  # depth updated, not duplicated
        self.assertEqual(self.config()["scan_roots"], [{"path": work, "depth": 2}])
        self.assertEqual(self.setup("--add-root", work, "--depth", "9")[0], 2)
        self.assertEqual(self.setup("--remove-root", work)[0], 0)
        self.assertEqual(self.config()["scan_roots"], [])
        self.assertEqual(self.setup("--remove-root", work)[0], 2)

    def test_atomic_private_write(self):
        self.setup("--add", self.folder("Developer", "web"))
        path = configlib.config_path(self.state)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual([n for n in os.listdir(self.state) if n.endswith(".tmp")], [])

    def test_one_mode_per_call(self):
        self.assertEqual(self.setup()[0], 2)
        self.assertEqual(self.setup("--list", "--discover")[0], 2)
        self.assertEqual(self.setup("--list", "--add", self.folder("a"))[0], 2)
        self.assertEqual(self.setup("--add", self.folder("a"), "--root", self.home)[0], 2)

    def test_list_without_config(self):
        rc, out, _ = self.setup("--list")
        self.assertEqual(rc, 0)
        self.assertIn("No project list saved yet", out)


# --------------------------------------------------------------------------
# Config validation
# --------------------------------------------------------------------------
class ConfigValidationTests(Base):
    def valid(self):
        return {"schema_version": 1, "projects": [{"name": "web", "path": os.path.join(self.td, "web")}],
                "scan_roots": [{"path": self.td, "depth": 2}], "updated_at": "2026-12-04T00:00:00Z"}

    def test_valid(self):
        self.assertEqual(configlib.check(self.valid()), self.valid())

    def test_invalid(self):
        cases = []
        for mutate in (
            lambda d: d.update(schema_version=2),
            lambda d: d.update(extra=True),
            lambda d: d.pop("scan_roots"),
            lambda d: d["projects"][0].update(path="relative/web"),
            lambda d: d["projects"][0].update(name="../x"),
            lambda d: d["projects"].append(dict(d["projects"][0])),
            lambda d: d["scan_roots"][0].update(depth=6),
            lambda d: d["scan_roots"][0].update(path="rel"),
            lambda d: d.update(updated_at="yesterday"),
        ):
            d = self.valid()
            mutate(d)
            cases.append(d)
        for d in cases:
            with self.assertRaises(configlib.ConfigError, msg=json.dumps(d)):
                configlib.check(d)

    def test_broken_file(self):
        write(configlib.config_path(self.state), "{not json")
        with self.assertRaises(configlib.ConfigError):
            configlib.load(self.state)
        self.assertEqual(self.setup("--list")[0], 2)

    def test_schema_copies_identical(self):
        import filecmp
        self.assertTrue(filecmp.cmp(os.path.join(_feed.ROOT, "schema", "config.schema.json"),
                                    os.path.join(_feed.ROOT, "skills", "security-checker", "schema", "config.schema.json"),
                                    shallow=False))


# --------------------------------------------------------------------------
# setup.py --discover
# --------------------------------------------------------------------------
class DiscoverTests(Base):
    def setUp(self):
        super().setUp()
        dev = self.folder("Developer")
        write(os.path.join(dev, "web", "package.json"))
        write(os.path.join(dev, "web", "package-lock.json"))
        write(os.path.join(dev, "org", "api", "go.mod"))
        write(os.path.join(dev, "org", "api", "requirements-dev.txt"))
        write(os.path.join(dev, "node_modules", "dep", "package.json"))   # skipped
        write(os.path.join(dev, ".hidden", "x", "Cargo.lock"))           # skipped
        write(os.path.join(dev, "a", "b", "c", "Gemfile.lock"))          # deeper than depth 2
        write(os.path.join(self.home, "Documents", "notes", "pyproject.toml"))  # never a default root
        write(os.path.join(self.home, "Desktop", "demo", "pom.xml"))
        outside = os.path.join(self.td, "elsewhere")
        write(os.path.join(outside, "linked", "composer.lock"))
        os.symlink(outside, os.path.join(self.home, "code"))                    # symlinked default root
        os.symlink(os.path.join(outside, "linked"), os.path.join(dev, "link"))  # symlinked project
        stamp = time.mktime((2026, 11, 30, 12, 0, 0, 0, 0, -1))
        for n in ("package.json", "package-lock.json"):
            os.utime(os.path.join(dev, "web", n), (stamp, stamp))

    def discover(self, *extra):
        rc, out, err = self.setup("--discover", "--json", *extra)
        self.assertEqual(rc, 0, err)
        return json.loads(out)

    def test_default_roots(self):
        self.assertEqual(setuplib.default_roots(self.home), [os.path.join(self.home, "Developer")])
        got = self.discover()
        self.assertEqual([(p["name"], p["ecosystems"]) for p in got["projects"]],
                         [("api", ["Go", "PyPI"]), ("web", ["npm"])])
        web = got["projects"][1]
        self.assertEqual(web["path"], os.path.join(self.home, "Developer", "web"))
        self.assertEqual(web["last_modified"], "2026-11-30")
        self.assertFalse(web["saved"])

    def test_explicit_root_and_depth(self):
        got = self.discover("--root", os.path.join(self.home, "Documents"))
        self.assertEqual([p["name"] for p in got["projects"]], ["notes"])
        got = self.discover("--depth", "3")
        self.assertIn("c", [p["name"] for p in got["projects"]])
        self.assertEqual(self.setup("--discover", "--root", os.path.join(self.home, "nope"))[0], 2)

    def test_text_output_and_saved_marker(self):
        self.setup("--add", os.path.join(self.home, "Developer", "web"))
        rc, out, _ = self.setup("--discover")
        self.assertEqual(rc, 0)
        self.assertIn("Found 2 project folder(s)", out)
        self.assertIn("~/Developer", out)
        lines = [l.split() for l in out.splitlines() if l.strip().startswith(("1", "2"))]
        self.assertEqual(lines[0][:4], ["1", "api", "~/Developer/org/api", "Go,"])
        self.assertEqual(lines[1][:5], ["2*", "web", "~/Developer/web", "npm", "2026-11-30"])
        self.assertIn("* already in the saved project list", out)
        self.assertTrue(self.discover()["projects"][1]["saved"])

    def test_discover_skips_state_folder(self):
        write(os.path.join(self.state, "proj", "package.json"))
        got = self.discover("--root", self.td, "--depth", "3")
        self.assertFalse(any(p["path"].startswith(self.state) for p in got["projects"]))

    def test_never_reads_contents_or_runs_processes(self):
        def forbidden(*a, **k):
            raise AssertionError("discover must not open files or start processes")
        patches = [mock.patch.object(builtins, "open", forbidden), mock.patch.object(io, "open", forbidden),
                   mock.patch.object(os, "open", forbidden), mock.patch.object(subprocess, "Popen", forbidden),
                   mock.patch.object(os, "system", forbidden), mock.patch.object(os, "popen", forbidden)]
        with contextlib.ExitStack() as stack:
            for p in patches:
                stack.enter_context(p)
            items = setuplib.discover(setuplib.default_roots(self.home), 2, self.state)
            out = io.StringIO()
            rc = setuplib.main(["--discover", "--json"], home=self.home, out=out)  # no config saved yet
        self.assertEqual(rc, 0)
        self.assertEqual([i["name"] for i in items], ["api", "web"])

    def test_never_opens_project_files_with_saved_list(self):
        self.setup("--add", os.path.join(self.home, "Developer", "web"))
        opened, real_open = [], builtins.open

        def spy(file, *a, **k):
            opened.append(os.path.realpath(file) if isinstance(file, str) else file)
            return real_open(file, *a, **k)
        with mock.patch.object(builtins, "open", spy), \
                mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no processes")):
            self.discover()
        self.assertFalse([p for p in opened if isinstance(p, str) and p.startswith(self.home + os.sep)])


# --------------------------------------------------------------------------
# local_check.py and the saved list
# --------------------------------------------------------------------------
class LocalCheckConfigTests(Base):
    def setUp(self):
        super().setUp()
        self.feed = os.path.join(self.td, "feed.json")
        with open(self.feed, "w", encoding="utf-8") as f:
            json.dump(_feed.feed(), f)
        self.web = self.folder("Developer", "web")
        npm_lock(self.web)
        self.api = self.folder("Developer", "api")
        npm_lock(self.api, "1.0.0")
        self.n = 0

    def run_check(self, *extra):
        self.n += 1
        args = ["--unverified-dev-input", self.feed, "--no-machine", "--state-dir", self.state,
                "--today", "2026-12-03", "--now", f"2026-12-03T1{self.n}:00:00Z", *extra]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = local_check.main(args)
        self.assertEqual(rc, 0, err.getvalue())
        md_path = out.getvalue().strip().splitlines()[-1].split("report: ", 1)[1]
        with open(os.path.join(os.path.dirname(md_path), "report.json"), encoding="utf-8") as f:
            rep = json.load(f)
        with open(md_path, encoding="utf-8") as f:
            return rep, f.read()

    def test_no_config_is_machine_only_with_note(self):
        rep, md = self.run_check()
        self.assertEqual(rep["scope"]["projects"], [])
        self.assertEqual(rep["scope"]["project_source"], "none")
        self.assertIn({"scope": "project", "project": None, "what": "projects",
                       "reason": "no project list saved; run setup.py"}, rep["unchecked"])
        self.assertIn("| project | projects | no project list saved; run setup.py |", md)

    def test_uses_config(self):
        self.setup("--add", self.web)
        self.setup("--add", self.api, "--name", "backend")
        rep, md = self.run_check()
        self.assertEqual(rep["scope"]["projects"], ["backend", "web"])
        self.assertEqual(rep["scope"]["project_source"], "config")
        self.assertIn("project list: saved project list", md)
        self.assertTrue(any(f["project"] == "web" for f in rep["findings"]))
        self.assertNotIn("no project list saved", md)

    def test_scan_root_reexpanded_each_run(self):
        root = self.folder("work")
        npm_lock(os.path.join(root, "one"))
        self.setup("--add-root", root)
        rep, _ = self.run_check()
        self.assertEqual(rep["scope"]["projects"], ["one"])
        npm_lock(os.path.join(root, "two"))
        rep, _ = self.run_check()
        self.assertEqual(rep["scope"]["projects"], ["one", "two"])

    def test_flags_override_and_no_config(self):
        self.setup("--add", self.web)
        rep, _ = self.run_check("--project", "only=" + self.api)
        self.assertEqual(rep["scope"]["projects"], ["only"])
        self.assertEqual(rep["scope"]["project_source"], "flags")
        rep, _ = self.run_check("--no-config")
        self.assertEqual(rep["scope"]["projects"], [])
        self.assertIn("saved project list ignored (--no-config)", [u["reason"] for u in rep["unchecked"]])

    def test_missing_paths_are_not_checked(self):
        gone_root = self.folder("gone-root")
        self.setup("--add", self.web, "--add", self.api)
        self.setup("--add-root", gone_root)
        shutil.rmtree(self.api)
        os.rmdir(gone_root)
        rep, md = self.run_check()
        self.assertEqual(rep["scope"]["projects"], ["web"])
        self.assertIn({"scope": "project", "project": "api", "what": "(project)",
                       "reason": "configured folder not found"}, rep["unchecked"])
        self.assertIn({"scope": "project", "project": None, "what": "scan root gone-root",
                       "reason": "configured scan root not found"}, rep["unchecked"])
        self.assertIn("| project:api | (project) | configured folder not found |", md)
        self.assertNotIn(self.home, md)  # labels only, never absolute paths

    def test_invalid_config_stops(self):
        write(configlib.config_path(self.state), json.dumps({"schema_version": 1}))
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = local_check.main(["--unverified-dev-input", self.feed, "--no-machine", "--state-dir", self.state])
        self.assertEqual(rc, 2)
        self.assertIn("config.json is invalid", err.getvalue())

    def _out_of_scope(self, rep):
        return [e for e in rep["changes"]["entries"] if e["change"] == "out-of-scope"]

    def test_removed_project_is_out_of_scope_not_resolved(self):
        self.setup("--add", self.web, "--add", self.api)
        first, _ = self.run_check()
        api_ids = {f["id"] for f in first["findings"] if f["project"] == "api"}
        self.assertTrue(api_ids)
        self.setup("--remove", "api")
        rep, md = self.run_check()
        c = rep["changes"]["counts"]
        self.assertEqual((c["resolved"], c["out_of_scope"], c["new"]), (0, len(api_ids), 0))
        self.assertEqual({e["id"] for e in self._out_of_scope(rep)}, api_ids)  # stable IDs
        self.assertEqual({x["code"] for e in self._out_of_scope(rep) for x in e["causes"]}, {"out_of_scope"})
        self.assertIn(f"new 0 · resolved 0 · changed 0 · out of scope {len(api_ids)} · unchanged", md)
        self.assertIn("[out of scope]", md)
        self.assertIn("reason: project no longer checked", md)

    def test_missing_folder_is_out_of_scope(self):
        self.setup("--add", self.web, "--add", self.api)
        self.run_check()
        shutil.rmtree(self.api)
        rep, _ = self.run_check()
        self.assertEqual(rep["changes"]["counts"]["resolved"], 0)
        self.assertTrue(self._out_of_scope(rep))
        self.assertTrue(all(e["project"] == "api" for e in self._out_of_scope(rep)))

    def test_fixed_version_still_resolved(self):
        self.setup("--add", self.web)
        self.run_check()
        npm_lock(self.web, "9.9.9")
        rep, _ = self.run_check()
        self.assertGreater(rep["changes"]["counts"]["resolved"], 0)
        self.assertEqual(rep["changes"]["counts"]["out_of_scope"], 0)

    def test_deterministic(self):
        self.setup("--add", self.web, "--add", self.api)
        self.run_check()
        self.setup("--remove", "api")
        a, md_a = self.run_check("--now", "2026-12-03T20:00:00Z")
        # same previous run and same input -> same report apart from the header timestamps
        runs = os.path.join(self.state, "runs", "2026-12-03")
        shutil.rmtree(os.path.join(runs, sorted(os.listdir(runs))[-1]))
        b, md_b = self.run_check("--now", "2026-12-03T20:00:00Z")
        self.assertEqual(a["changes"], b["changes"])
        self.assertEqual(md_a, md_b)


if __name__ == "__main__":
    unittest.main()
