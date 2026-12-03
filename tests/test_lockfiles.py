"""Project lockfile / manifest parsers (fixtures use fake package names)."""
import os
import tempfile
import unittest
from unittest import mock

from _feed import FIXTURES
from _path import ROOT  # noqa: F401

from checklib import lockfiles
from checklib.lockfiles import LockfileError


def _w(path, data):
    with open(path, "wb" if isinstance(data, bytes) else "w") as f:
        f.write(data)


def read(*parts):
    with open(os.path.join(FIXTURES, *parts), encoding="utf-8") as f:
        return f.read()


def pkgs(proj):
    res = lockfiles.scan_project(os.path.join(FIXTURES, proj))
    return {(p["ecosystem"], p["name"], p["version"], p["location"]) for p in res["packages"]}, res


class JavaScriptTests(unittest.TestCase):
    def test_package_lock_v3(self):
        got = set(lockfiles.parse_package_lock(read("js-npm", "package-lock.json")))
        self.assertEqual(got, {("scfx-http", "1.2.3"), ("@scfx/crypto-kit", "2.0.1"), ("scfx-typo-squat", "1.0.0"),
                               ("scfx-deep", "0.4.0"), ("scfx-real-name", "3.1.0")})  # alias resolved, links skipped

    def test_package_lock_v1(self):
        text = '{"lockfileVersion": 1, "dependencies": {"scfx-a": {"version": "1.0.0", "dependencies": {"scfx-b": {"version": "2.0.0"}}}}}'
        self.assertEqual(set(lockfiles.parse_package_lock(text)), {("scfx-a", "1.0.0"), ("scfx-b", "2.0.0")})

    def test_direct_flag_from_package_json(self):
        _, res = pkgs("js-npm")
        direct = {p["name"]: p["direct"] for p in res["packages"]}
        self.assertTrue(direct["scfx-http"])
        self.assertFalse(direct["scfx-deep"])

    def test_pnpm_v9_and_v6_keys(self):
        got = set(lockfiles.parse_pnpm_lock(read("js-pnpm", "pnpm-lock.yaml")))
        self.assertEqual(got, {("scfx-http", "1.2.3"), ("@scfx/crypto-kit", "2.0.1"), ("scfx-legacy", "0.9.0")})

    def test_pnpm_v5_key(self):
        text = "lockfileVersion: 5.4\n\npackages:\n\n  /scfx-old/1.0.2:\n    resolution: {}\n  /@scfx/scoped/2.1.0_peer:\n    dev: false\n"
        self.assertEqual(set(lockfiles.parse_pnpm_lock(text)), {("scfx-old", "1.0.2"), ("@scfx/scoped", "2.1.0")})

    def test_yarn_v1_and_berry(self):
        v1 = set(lockfiles.parse_yarn_lock(read("js-yarn", "yarn.lock")))
        berry = set(lockfiles.parse_yarn_lock(read("js-berry", "yarn.lock")))
        expect = {("scfx-http", "1.2.3"), ("@scfx/crypto-kit", "2.0.1")}
        self.assertEqual(v1, expect)
        self.assertEqual(berry, expect)  # workspace entry and __metadata skipped

    def test_bun_lock_jsonc(self):
        got = set(lockfiles.parse_bun_lock(read("js-bun", "bun.lock")))
        self.assertEqual(got, {("scfx-http", "1.2.3"), ("@scfx/crypto-kit", "2.0.1")})  # workspace skipped

    def test_bun_lockb_and_missing_lock_reported(self):
        with tempfile.TemporaryDirectory() as td:
            _w(os.path.join(td, "bun.lockb"), b"\x00bin")
            _w(os.path.join(td, "package.json"), "{}")
            res = lockfiles.scan_project(td)
        self.assertTrue(any(u["what"] == "bun.lockb" for u in res["unchecked"]))
        with tempfile.TemporaryDirectory() as td:
            _w(os.path.join(td, "package.json"), "{}")
            res = lockfiles.scan_project(td)
        self.assertTrue(any("no lockfile" in u["reason"] for u in res["unchecked"]))


class PythonTests(unittest.TestCase):
    def test_uv(self):
        self.assertEqual(set(lockfiles.parse_uv_lock(read("py-uv", "uv.lock"))),
                         {("scfx_requests", "2.0.0"), ("scfx-crypto", "41.0.0")})  # editable project skipped

    def test_poetry(self):
        self.assertEqual(lockfiles.parse_poetry_lock(read("py-poetry", "poetry.lock")), [("scfx-requests", "2.0.0")])

    def test_pipfile(self):
        self.assertEqual(set(lockfiles.parse_pipfile_lock(read("py-pipenv", "Pipfile.lock"))),
                         {("scfx-requests", "2.0.0"), ("scfx-lint", "1.1.0")})

    def test_requirements_pins_only(self):
        pinned, unpinned = lockfiles.parse_requirements(read("py-req", "requirements.txt"))
        self.assertEqual(set(pinned), {("scfx-requests", "2.0.0"), ("scfx_yaml", "5.4.1")})
        self.assertEqual(unpinned, 1)
        got, _ = pkgs("py-req")
        self.assertIn(("PyPI", "scfx-lint", "1.1.0", "requirements-dev.txt"), got)

    def test_python_version_file(self):
        _, res = pkgs("py-uv")
        self.assertEqual(res["runtimes"], [{"runtime": "python", "version": "3.8.18", "location": ".python-version"}])


class GoRustJavaRubyPhpTests(unittest.TestCase):
    def test_go_mod(self):
        gm = lockfiles.parse_go_mod(read("go-mod", "go.mod"))
        self.assertEqual(gm["requires"], [("example.com/scfx/netlib", "1.4.0"), ("example.com/scfx/new", "0.2.0")])
        self.assertEqual((gm["go"], gm["toolchain"], gm["local_replaces"]), ("1.21", "1.21.4", 1))

    def test_go_sum_highest_zip_version(self):
        self.assertEqual(lockfiles.parse_go_sum(read("go-mod", "go.sum")),
                         [("example.com/scfx/netlib", "1.4.0"), ("example.com/scfx/sumonly", "0.9.0")])
        got, res = pkgs("go-mod")
        self.assertIn(("Go", "example.com/scfx/sumonly", "0.9.0", "go.sum"), got)
        self.assertNotIn(("Go", "example.com/scfx/netlib", "1.4.0", "go.sum"), got)  # go.mod wins
        self.assertEqual(res["runtimes"][0]["version"], "1.21.4")

    def test_cargo(self):
        self.assertEqual(lockfiles.parse_cargo_lock(read("rust", "Cargo.lock")), [("scfx_tls", "0.21.0")])
        _, res = pkgs("rust")
        self.assertEqual(res["runtimes"][0], {"runtime": "rust", "version": "1.70.0", "location": "rust-toolchain.toml"})

    def test_gradle_lockfile(self):
        self.assertEqual(lockfiles.parse_gradle_lockfile(read("java-gradle", "gradle.lockfile")),
                         [("com.example.scfx:scfx-core", "1.2.0"), ("com.example.scfx:scfx-crypto", "1.70")])

    def test_pom_explicit_versions_and_properties(self):
        got, unresolved = lockfiles.parse_pom(read("java-maven", "pom.xml"))
        self.assertEqual(set(got), {("com.example.scfx:scfx-core", "2.3.1"), ("com.example.scfx:scfx-json", "1.0.4")})
        self.assertEqual(unresolved, 1)

    def test_pom_with_dtd_refused(self):
        with self.assertRaises(LockfileError):
            lockfiles.parse_pom('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><project/>')

    def test_gemfile_lock(self):
        gems, ruby = lockfiles.parse_gemfile_lock(read("ruby", "Gemfile.lock"))
        self.assertEqual(set(gems), {("scfx-rack", "2.2.3"), ("scfx-native", "1.15.4")})
        self.assertEqual(ruby, "2.7.8")

    def test_composer_lock(self):
        self.assertEqual(set(lockfiles.parse_composer_lock(read("php", "composer.lock"))),
                         {("scfx/http-client", "5.4.0"), ("scfx/test-kit", "9.6.0")})  # dev-main skipped

    def test_runtime_files(self):
        files = {".nvmrc": "v20.11.1\n", ".tool-versions": "nodejs 18.19.0\npython 3.11.7 3.10.1\njava temurin-17.0.2+8\n",
                 ".sdkmanrc": "java=21.0.1-tem\n", ".ruby-version": "ruby-3.2.2\n", "rust-toolchain": "stable\n"}
        got = lockfiles.parse_runtime_files(files.get)
        self.assertIn(("node", "20.11.1", ".nvmrc"), got)
        self.assertIn(("node", "18.19.0", ".tool-versions"), got)
        self.assertIn(("python", "3.11.7", ".tool-versions"), got)
        self.assertIn(("java", "17.0.2", ".tool-versions"), got)
        self.assertIn(("java", "21.0.1", ".sdkmanrc"), got)
        self.assertIn(("ruby", "3.2.2", ".ruby-version"), got)
        self.assertFalse(any(r == "rust" for r, _, _ in got))  # "stable" is not a version


class FileSafetyTests(unittest.TestCase):
    def test_symlinked_lockfile_not_followed(self):
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as other:
            target = os.path.join(other, "secret.json")
            _w(target, '{"packages": {"node_modules/x": {"version": "1.0.0"}}}')
            os.symlink(target, os.path.join(td, "package-lock.json"))
            res = lockfiles.scan_project(td)
        self.assertEqual(res["packages"], [])

    def test_size_cap(self):
        with tempfile.TemporaryDirectory() as td:
            _w(os.path.join(td, "yarn.lock"), "x" * 100)
            with mock.patch.object(lockfiles, "MAX_FILE_BYTES", 10):
                res = lockfiles.scan_project(td)
        self.assertTrue(any(u["what"] == "yarn.lock" and "read failed" in u["reason"] for u in res["unchecked"]))

    def test_invalid_json_reported_not_raised(self):
        with tempfile.TemporaryDirectory() as td:
            _w(os.path.join(td, "package-lock.json"), "{nope")
            res = lockfiles.scan_project(td)
        self.assertTrue(any("parse failed" in u["reason"] for u in res["unchecked"]))

    def test_discover_is_shallow_and_skips_vendor_dirs(self):
        with tempfile.TemporaryDirectory() as td:
            for d in ("a", "a/node_modules/pkg", "b/c", "b/c/d/e", ".hidden"):
                os.makedirs(os.path.join(td, d), exist_ok=True)
            for d in ("a", "a/node_modules/pkg", "b/c", "b/c/d/e", ".hidden"):
                _w(os.path.join(td, d, "package-lock.json"), "{}")
            with tempfile.TemporaryDirectory() as outside:
                _w(os.path.join(outside, "go.mod"), "module x\n")
                os.symlink(outside, os.path.join(td, "linked"))
                found = {os.path.relpath(p, td) for p in lockfiles.discover_projects(td, 2)}
        self.assertEqual(found, {"a", os.path.join("b", "c")})


if __name__ == "__main__":
    unittest.main()
