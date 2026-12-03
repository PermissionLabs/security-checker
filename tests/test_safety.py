"""No network unless opted in; no project tools ever run; only allowlisted
machine commands; names/versions from new parsers never reach a command."""
import contextlib
import getpass
import io
import json
import os
import shlex
import socket
import subprocess
import tempfile
import unittest
from datetime import date
from unittest import mock

import _feed

import local_check
from checklib import machine, osv_online, templates

TODAY = date(2026, 12, 3)
ALL_FIXTURES = sorted(os.listdir(_feed.FIXTURES))


class Tripwire:
    """Records every attempt to open a network connection or start a process."""

    def __init__(self):
        self.calls = []

    def hit(self, kind):
        def f(*a, **k):
            self.calls.append((kind, a[:1]))
            raise AssertionError(f"unexpected {kind}")
        return f

    @contextlib.contextmanager
    def network(self):
        with mock.patch.object(socket.socket, "connect", self.hit("socket.connect")), \
                mock.patch.object(socket, "create_connection", self.hit("create_connection")), \
                mock.patch("urllib.request.urlopen", self.hit("urlopen")), \
                mock.patch("http.client.HTTPConnection.connect", self.hit("http.connect")):
            yield

    @contextlib.contextmanager
    def processes(self):
        names = ["system", "popen", "execv", "execve", "execvp", "execvpe", "posix_spawn", "posix_spawnp",
                 "spawnv", "spawnvp", "fork"]
        with contextlib.ExitStack() as st:
            st.enter_context(mock.patch.object(subprocess, "Popen", self.hit("subprocess.Popen")))
            st.enter_context(mock.patch.object(subprocess, "run", self.hit("subprocess.run")))
            st.enter_context(mock.patch.object(subprocess, "call", self.hit("subprocess.call")))
            st.enter_context(mock.patch.object(subprocess, "check_output", self.hit("subprocess.check_output")))
            for n in names:
                if hasattr(os, n):
                    st.enter_context(mock.patch.object(os, n, self.hit(f"os.{n}")))
            yield


def write_feed(td, items=None):
    fp = os.path.join(td, "feed.json")
    with open(fp, "w", encoding="utf-8") as f:
        json.dump(_feed.feed(items), f)
    return fp


def quiet(fn, *a):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = fn(*a)
    return rc, out.getvalue(), err.getvalue()


class NoProjectToolsTests(unittest.TestCase):
    def test_project_scan_starts_no_process_and_no_network(self):
        tw = Tripwire()
        with tempfile.TemporaryDirectory() as td:
            fp = write_feed(td, _feed.base_items() + _feed.hostile_items())
            args = ["--unverified-dev-input", fp, "--no-machine", "--state-dir", os.path.join(td, "s"),
                    "--today", "2026-12-03", "--scan-root", _feed.FIXTURES]
            with tw.processes(), tw.network():
                rc, out, _ = quiet(local_check.main, args)
        self.assertEqual(rc, 0, out)
        self.assertEqual(tw.calls, [])
        for d in ALL_FIXTURES:  # fixture scripts/Makefiles never ran
            self.assertFalse(os.path.exists(os.path.join(_feed.FIXTURES, d, "SHOULD_NOT_EXIST")))

    def test_machine_scope_only_allowlisted_argv(self):
        seen = []

        def fake_run(argv, **kw):
            seen.append((tuple(argv), kw))
            return mock.Mock(returncode=0, stdout="", stderr="")

        allowed = {tuple(v) for v in templates.INVENTORY_COMMANDS.values()}
        with tempfile.TemporaryDirectory() as td:
            osr = os.path.join(td, "os-release")
            with open(osr, "w") as f:
                f.write('ID=ubuntu\nVERSION_ID="22.04"\n')
            with mock.patch("shutil.which", return_value="/opt/fake/bin/tool"), \
                    mock.patch.object(subprocess, "run", fake_run), \
                    mock.patch.object(subprocess, "Popen", Tripwire().hit("Popen")):
                inv = machine.collect_machine(plat="linux", home=td, os_release_path=osr)
        self.assertTrue(seen)
        for argv, kw in seen:
            self.assertIn(argv, allowed)
            self.assertIs(kw.get("shell"), False)
            self.assertIsNotNone(kw.get("timeout"))
            self.assertEqual(kw.get("stdin"), subprocess.DEVNULL)
            self.assertTrue(os.path.basename(kw["cwd"]).startswith("sc-inv-"))  # empty temp dir, not a project
            self.assertFalse(any(kw["cwd"].startswith(os.path.join(_feed.FIXTURES, d)) for d in ALL_FIXTURES))
            for k, v in templates.SAFE_ENV.items():
                self.assertEqual(kw["env"][k], v)
        self.assertIn({"runtime": "ubuntu", "version": "22.04", "location": "/etc/os-release"}, inv["runtimes"])

    def test_inventory_command_table_has_no_parameters(self):
        for tid, argv in templates.INVENTORY_COMMANDS.items():
            for part in argv:
                self.assertNotRegex(part, r"[{}$;|&<>`]", tid)

    def test_darwin_stub_guard(self):
        calls = []

        def fake_inv(tid, runner=None, timeout=30):
            calls.append(tid)
            return None  # guard fails -> tool must not be run

        with mock.patch("shutil.which", side_effect=lambda n: f"/usr/bin/{n}"), \
                mock.patch.object(machine, "run_inventory", fake_inv):
            inv = machine.collect_machine(plat="darwin", home=tempfile.gettempdir())
        self.assertNotIn("python3.version", calls)
        self.assertNotIn("git.version", calls)
        self.assertNotIn("java.version", calls)
        self.assertIn("xcode.clt", calls)
        self.assertTrue(any("stub" in u["reason"] for u in inv["unchecked"]))


class InjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        projs = [(p, os.path.join(_feed.FIXTURES, p)) for p in ("hostile", "js-npm", "php", "rust")]
        cls.rep, cls.md, _, _ = local_check.check([_feed.feed(_feed.base_items() + _feed.hostile_items())],
                                                  projects=projs, machine_scope=False, today=TODAY)

    def test_hostile_findings_reported_without_commands(self):
        hostile = {"scfx-ok; touch pwned", "$(id)", "--registry=https://evil.example.com", "scfx/x; rm -rf ~",
                   "scfx$(id)"}
        found = {f["package"] for f in self.rep["findings"]}
        self.assertTrue(hostile <= found)
        for f in self.rep["findings"]:
            for s in f["suggestions"]:
                if s["kind"] != "command":
                    continue
                for name in hostile:
                    self.assertNotIn(name, s["text"])
                argv = shlex.split(s["text"])
                for tok in argv[1:]:
                    self.assertNotRegex(tok, r"[;|&`$]")
                    if tok.startswith("-"):
                        self.assertIn(tok, {"-g", "--upgrade", "--precise", "--upgrade-package", "-m", "-p",
                                            "--conservative", "--with-dependencies"})
        for f in self.rep["findings"]:
            if f["package"] in hostile:
                self.assertTrue(f["suggestions"])
                self.assertTrue(all(s["kind"] == "sentence" for s in f["suggestions"]))
                self.assertTrue(all("disallowed characters" in s["text"] for s in f["suggestions"]))

    def test_bad_versions_dropped_by_parser(self):
        self.assertFalse(any("1.0.0;id" in v for f in self.rep["findings"] for v in f["installed"]))

    def test_markdown_keeps_hostile_text_inert(self):
        for line in self.md.splitlines():
            if line.startswith("| ") and "malicious package" in line:
                cells = [c for c in line.split(" | ")]
                self.assertEqual(len(cells), 9, line)
        self.assertNotIn("<", self.md.replace("&lt;", ""))

    def test_feed_suggestion_templates_reject_parser_values(self):
        for name in ("scfx-ok; touch pwned", "$(id)", "--registry=https://evil.example.com", "`reboot`"):
            with self.assertRaises(templates.TemplateError):
                templates.fix_argv("npm.remove", {"name": name})
        for name in ("scfx/x; rm -rf ~", "scfx/y|sh"):
            with self.assertRaises(templates.TemplateError):
                templates.fix_argv("composer.update", {"name": name})
        with self.assertRaises(templates.TemplateError):
            templates.fix_argv("uv.upgrade", {"name": "scfx-ok", "version": "1.0;id"})
        with self.assertRaises(templates.TemplateError):
            templates.validate_name("maven", "g:a;id")


class OnlineOsvTests(unittest.TestCase):
    def test_off_by_default_no_network(self):
        tw = Tripwire()
        with tempfile.TemporaryDirectory() as td:
            fp = write_feed(td)
            args = ["--unverified-dev-input", fp, "--state-dir", os.path.join(td, "s"), "--today", "2026-12-03",
                    "--project", os.path.join(_feed.FIXTURES, "js-npm"), "--no-commands"]
            with tw.network():
                rc, out, err = quiet(local_check.main, args)
        self.assertEqual(rc, 0)
        self.assertEqual(tw.calls, [])
        self.assertNotIn("online-osv", err)

    def test_opt_in_sends_only_name_and_version(self):
        sent = []

        def fake_http(url, data=None):
            sent.append((url, data))
            if data is not None:
                q = json.loads(data)["queries"]
                return {"results": [{"vulns": [{"id": "GHSA-scfx-onln-0001"}]} if x["package"]["name"] == "scfx-deep"
                                    else {} for x in q]}
            return {"id": "GHSA-scfx-onln-0001", "aliases": ["CVE-2026-59999"],
                    "affected": [{"package": {"ecosystem": "npm", "name": "scfx-deep"},
                                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.4.1"}]}]}],
                    "database_specific": {"severity": "CRITICAL"}}

        with tempfile.TemporaryDirectory() as td:
            fp = write_feed(td)
            state = os.path.join(td, "s")
            args = ["--unverified-dev-input", fp, "--state-dir", state, "--today", "2026-12-03", "--no-machine",
                    "--project", "secret-name=" + os.path.join(_feed.FIXTURES, "js-npm"), "--online-osv",
                    "--now", "2026-12-03T12:00:00Z"]
            with mock.patch.object(osv_online, "_http", fake_http):
                rc, out, err = quiet(local_check.main, args)
            run_dir = os.path.join(state, "runs", "2026-12-03", "T120000Z")
            with open(os.path.join(run_dir, "report.json")) as f:
                rep = json.load(f)
            self.assertTrue(os.path.isfile(os.path.join(run_dir, "osv-request.json")))
        self.assertEqual(rc, 0)
        self.assertIn("[online-osv] on", err)
        self.assertIn("packages sent", err)
        self.assertTrue(all(u.startswith("https://api.osv.dev/") for u, _ in sent))
        body = sent[0][1].decode()
        payload = json.loads(body)
        for q in payload["queries"]:
            self.assertEqual(set(q), {"package", "version"})
            self.assertEqual(set(q["package"]), {"ecosystem", "name"})
        for secret in ("secret-name", "js-npm", _feed.FIXTURES, os.path.expanduser("~"), socket.gethostname(),
                       getpass.getuser(), "package-lock.json"):
            self.assertNotIn(secret, body)
        self.assertTrue(rep["header"]["input"]["online_osv"]["enabled"])
        f = [f for f in rep["findings"] if f["package"] == "scfx-deep"][0]
        self.assertEqual((f["advisory"], f["fixed"], f["priority"]), ("CVE-2026-59999", "0.4.1", "high"))

    def test_query_failure_is_reported_not_raised(self):
        def boom(url, data=None):
            raise osv_online.OnlineError("URLError")
        recs, meta = osv_online.query([{"ecosystem": "npm", "name": "scfx-a", "version": "1.0.0"}], http=boom)
        self.assertEqual(recs, [])
        self.assertEqual(meta["error"], "URLError")


if __name__ == "__main__":
    unittest.main()
