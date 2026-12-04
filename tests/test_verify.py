"""Signature/integrity verification must fail closed."""
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from datetime import date, datetime, timedelta, timezone

from _path import ROOT, SKILL_SCRIPTS

import fetch_verify
import local_check
from checklib import feedcache
from fetch_verify import VerificationError, verify_release
from test_command_injection import _item

TAG = "v2026.12.03"


def make_assets(tamper_sums=False, wrong_repo=False, tag=TAG, feed_date="2026-12-03"):
    adv = {"schema_version": "1.0", "kind": "advisories",
           "repo": "someone/else" if wrong_repo else "PermissionLabs/security-checker",
           "tag": tag, "feed_date": feed_date, "generated_at": "2026-12-03T12:00:00Z",
           "items": [_item()], "reference": {}, "notice": "n"}
    files = {"advisories.json": json.dumps(adv).encode(), "release-notes.md": b"# notes\n"}
    sums = "".join(f"{hashlib.sha256(v).hexdigest()}  {k}\n" for k, v in files.items())
    if tamper_sums:
        sums = sums.replace(sums[:8], "00000000", 1)
    files["SHA256SUMS"] = sums.encode()
    return files


def downloader_for(files):
    def dl(url, path):
        name = url.rsplit("/", 1)[1]
        with open(path, "wb") as f:
            f.write(files[name])
    return dl


def release_json(files, tag=TAG, immutable=True, draft=False, digests=None):
    assets = [{"name": k, "digest": "sha256:" + hashlib.sha256(v).hexdigest()} for k, v in files.items()]
    if digests:
        for a in assets:
            if a["name"] in digests:
                a["digest"] = digests[a["name"]]
    return json.dumps({"tag_name": tag, "draft": draft, "immutable": immutable, "assets": assets})


def runner_for(files, tag=TAG, calls=None, attest_rc=0, api_rc=0, **rel):
    def run(argv):
        if calls is not None:
            calls.append(argv)
        if argv[:2] == ["gh", "api"]:
            return api_rc, release_json(files, tag=tag, **rel) if api_rc == 0 else "error"
        if argv[:3] == ["gh", "attestation", "verify"]:
            return attest_rc, ""
        return 99, "unexpected command"
    return run


class VerifyTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dest = self.td.name

    def tearDown(self):
        self.td.cleanup()

    def run_verify(self, files, runner=None, tag=TAG, today=date(2026, 12, 3)):
        runner = runner or runner_for(files, tag=tag)
        return verify_release(tag, self.dest, runner=runner, downloader=downloader_for(files), today=today)

    def test_success_writes_record(self):
        calls = []
        files = make_assets()
        dest, rec = self.run_verify(files, runner=runner_for(files, calls=calls))
        self.assertEqual(rec["checks"], ["sha256sums", "release_immutable", "release_asset", "attestation", "schema"])
        self.assertTrue(os.path.exists(os.path.join(dest, "verification.json")))
        self.assertEqual(calls[0][:3], ["gh", "api", "repos/PermissionLabs/security-checker/releases/tags/" + TAG])
        self.assertIn("--signer-workflow", calls[1])
        self.assertIn("PermissionLabs/security-checker/.github/workflows/release-prep.yml", calls[1])
        self.assertEqual(len(calls), 2)

    def _assert_stops(self, **kw):
        with self.assertRaises(VerificationError):
            self.run_verify(kw.pop("files", make_assets()), **kw)
        self.assertFalse(os.path.exists(os.path.join(self.dest, TAG)), "files must be removed on failure")

    def test_attestation_failure_stops(self):
        self._assert_stops(runner=runner_for(make_assets(), attest_rc=1))

    def test_release_not_immutable_stops(self):
        self._assert_stops(runner=runner_for(make_assets(), immutable=False))

    def test_release_immutable_missing_stops(self):
        self._assert_stops(runner=lambda a: (0, json.dumps({"tag_name": TAG, "draft": False, "assets": []}))
                           if a[1] == "api" else (0, ""))

    def test_draft_release_stops(self):
        self._assert_stops(runner=runner_for(make_assets(), draft=True))

    def test_release_lookup_wrong_tag_stops(self):
        self._assert_stops(runner=runner_for(make_assets(), tag="v2026.12.03.1"))

    def test_release_lookup_failure_stops(self):
        self._assert_stops(runner=runner_for(make_assets(), api_rc=1))

    def test_release_lookup_bad_json_stops(self):
        self._assert_stops(runner=lambda a: (0, "not json") if a[1] == "api" else (0, ""))

    def test_error_includes_gh_message(self):
        files = make_assets()
        run = runner_for(files)
        msg = "Error creating Sigstore verifier: no valid Sigstore verifiers could be initialized"
        with self.assertRaises(VerificationError) as cm:
            self.run_verify(files, runner=lambda a: (1, "noise\n" + msg + "\x1b\n") if a[1] == "attestation" else run(a))
        self.assertIn("no valid Sigstore verifiers", str(cm.exception))
        self.assertNotIn("\x1b", str(cm.exception))

    def test_gh_cache_env(self):
        old = fetch_verify.GH_CACHE_DIR
        try:
            fetch_verify.GH_CACHE_DIR = "/state/gh-cache"
            self.assertEqual(fetch_verify.gh_env()["XDG_CACHE_HOME"], "/state/gh-cache")
            fetch_verify.GH_CACHE_DIR = None
            self.assertEqual(fetch_verify.gh_env().get("XDG_CACHE_HOME"), os.environ.get("XDG_CACHE_HOME"))
        finally:
            fetch_verify.GH_CACHE_DIR = old

    def test_asset_mismatch_stops(self):
        for name in ("advisories.json", "release-notes.md", "SHA256SUMS"):
            self._assert_stops(runner=runner_for(make_assets(), digests={name: "sha256:" + "0" * 64}))

    def test_asset_missing_from_release_stops(self):
        files = make_assets()
        rel = json.loads(release_json(files))
        rel["assets"] = [a for a in rel["assets"] if a["name"] != "release-notes.md"]
        self._assert_stops(runner=lambda a: (0, json.dumps(rel)) if a[1] == "api" else (0, ""))

    def test_gh_missing_stops(self):
        self._assert_stops(runner=lambda a: (127, "gh not found"))

    def test_checksum_mismatch_stops(self):
        self._assert_stops(files=make_assets(tamper_sums=True))

    def test_wrong_repo_in_payload_stops(self):
        self._assert_stops(files=make_assets(wrong_repo=True))

    def test_bad_tag_stops(self):
        for bad in ("latest", "v2026.12.03;id", "../v2026.12.03", "--help"):
            with self.assertRaises(VerificationError):
                self.run_verify(make_assets(), tag=bad)

    def test_stale_release_stops(self):
        with self.assertRaises(VerificationError):
            self.run_verify(make_assets(), today=date(2027, 1, 30))

    def test_local_check_refuses_unverified_or_modified(self):
        dest, _ = self.run_verify(make_assets())
        script = os.path.join(SKILL_SCRIPTS, "local_check.py")
        out = os.path.join(self.dest, "reports")
        # tamper after verification
        with open(os.path.join(dest, "advisories.json"), "a") as f:
            f.write(" ")
        p = subprocess.run([sys.executable, "-I", script, "--verified-dir", dest, "--out", out, "--no-commands"],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)
        self.assertFalse(os.path.exists(out))
        # no verification record at all
        os.remove(os.path.join(dest, "verification.json"))
        p = subprocess.run([sys.executable, "-I", script, "--verified-dir", dest, "--out", out, "--no-commands"],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)

    def test_cli_exit_code_on_failure(self):
        orig = fetch_verify.verify_release
        try:
            def boom(*a, **k):
                raise VerificationError("attestation verification failed")
            fetch_verify.verify_release = boom
            self.assertEqual(fetch_verify.main(["--tag", TAG, "--dest", self.dest]), 2)
        finally:
            fetch_verify.verify_release = orig


class ReReleaseTests(unittest.TestCase):
    """Same-day re-release tags vYYYY.MM.DD.N (the first tag was published
    without a release attestation)."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dest = self.td.name

    def tearDown(self):
        self.td.cleanup()

    def test_parse_tag(self):
        self.assertEqual(fetch_verify.parse_tag("v2026.12.03"), (date(2026, 12, 3), 0))
        self.assertEqual(fetch_verify.parse_tag("v2026.12.03.2"), (date(2026, 12, 3), 2))
        self.assertEqual(fetch_verify.parse_tag("v2026.12.03.12"), (date(2026, 12, 3), 12))
        for bad in ("v2026.12.03.0", "v2026.12.03.01", "v2026.12.03.100", "v2026.12.03.", "v2026.13.03",
                    "v2026.12.03\n", "v2026.12.03.1;id"):
            self.assertIsNone(fetch_verify.parse_tag(bad), bad)

    def test_latest_prefers_highest_n_of_newest_date(self):
        tags = ["v2026.12.02.3", "v2026.12.03", "v2026.12.03.2", "v2026.12.03.10", "v2026.12.03.1", "junk"]
        self.assertEqual(fetch_verify.latest_date_tags(tags),
                         ["v2026.12.03.10", "v2026.12.03.2", "v2026.12.03.1", "v2026.12.03"])
        with self.assertRaises(VerificationError):
            fetch_verify.latest_date_tags(["junk"])

    def test_list_tags_ignores_drafts(self):
        data = [{"tag_name": "v2026.12.03.1", "draft": True}, {"tag_name": "v2026.12.03", "draft": False},
                {"tag_name": "x", "draft": False}]
        calls = []
        runner = lambda a: calls.append(a) or (0, json.dumps(data))
        self.assertEqual(fetch_verify.list_tags(runner), ["v2026.12.03"])
        self.assertEqual(calls[0][:3], ["gh", "api", "repos/PermissionLabs/security-checker/releases?per_page=100"])

    def test_list_tags_failure_stops(self):
        for runner in (lambda a: (1, "err"), lambda a: (0, "not json"), lambda a: (0, "{}")):
            with self.assertRaises(VerificationError):
                fetch_verify.list_tags(runner)

    def test_backfill_groups_by_date(self):
        tags = ["v2026.12.01", "v2026.12.01.1", "v2026.12.02", "v2026.12.03", "v2026.12.03.1"]
        got = fetch_verify.backfill_groups(tags, date(2026, 12, 3), 30, {"v2026.12.02"}, skip=["v2026.12.03.1"])
        self.assertEqual(got, [(date(2026, 12, 1), ["v2026.12.01.1", "v2026.12.01"])])

    def _verify(self, tag, feed_date="2026-12-03", doc_tag=None):
        files = make_assets(tag=doc_tag or tag, feed_date=feed_date)
        return verify_release(tag, self.dest, runner=runner_for(files, tag=tag), downloader=downloader_for(files),
                              today=date(2026, 12, 3))

    def test_n_tag_verifies_with_matching_date(self):
        _, rec = self._verify("v2026.12.03.1")
        self.assertEqual(rec["tag"], "v2026.12.03.1")

    def test_n_tag_date_mismatch_stops(self):
        with self.assertRaises(VerificationError):
            self._verify("v2026.12.03.1", feed_date="2026-12-02")
        with self.assertRaises(VerificationError):
            self._verify("v2026.12.03.1", doc_tag="v2026.12.03")  # payload tag must be the .N tag
        self.assertFalse(os.path.exists(os.path.join(self.dest, "v2026.12.03.1")))

    def _main(self, tags, bad, extra=()):
        """Run main() with a mocked release list; tags in `bad` fail verification."""
        tried = []

        def fake_verify(tag, dest_root, **kw):
            tried.append(tag)
            if tag in bad:
                raise VerificationError("release_immutable verification failed (exit 1)")
            d = os.path.join(dest_root, tag)
            os.makedirs(d, exist_ok=True)
            doc = {"tag": tag, "feed_date": fetch_verify.parse_tag(tag)[0].isoformat()}
            path = os.path.join(d, "advisories.json")
            with open(path, "w") as f:
                json.dump(doc, f)
            return d, {"tag": tag, "sha256": fetch_verify.sha256_file(path), "checks": ["all"]}
        state = os.path.join(self.dest, "state")
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(fetch_verify, "list_tags", return_value=tags), \
                mock.patch.object(fetch_verify, "verify_release", side_effect=fake_verify), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = fetch_verify.main(["--state-dir", state, *extra])
        return rc, tried, out.getvalue(), err.getvalue(), state

    @staticmethod
    def _tag(days_ago, n=0):
        d = datetime.now(timezone.utc).date() - timedelta(days=days_ago)
        return "v" + d.strftime("%Y.%m.%d") + (f".{n}" if n else "")

    def test_latest_falls_back_within_its_date_only_after_full_verification(self):
        t0, t1 = self._tag(0), self._tag(0, 1)
        rc, tried, out, _, state = self._main([t0, t1], bad={t1})
        self.assertEqual(rc, 0)
        self.assertEqual(tried, [t1, t0])
        self.assertIn(f"Superseded: {t1}", out)
        self.assertTrue(feedcache.has(state, t0))
        self.assertFalse(feedcache.has(state, t1))

    def test_latest_date_failure_exits_2(self):
        t0, t1 = self._tag(0), self._tag(0, 1)
        rc, tried, _, err, _ = self._main([t0, t1], bad={t0, t1})
        self.assertEqual(rc, 2)
        self.assertEqual(tried, [t1, t0])
        self.assertIn("Stopping the check", err)

    def test_backfill_skips_superseded_and_continues_past_failed_dates(self):
        latest = self._tag(0)
        a0, a1 = self._tag(1), self._tag(1, 1)      # a0 broken, a1 is the re-release
        b0, b1, b2 = self._tag(2), self._tag(2, 1), self._tag(2, 2)  # b2 verifies first
        c0 = self._tag(3)                             # nothing verifies for this date
        d0 = self._tag(4)
        rc, tried, out, err, state = self._main([latest, a0, a1, b0, b1, b2, c0, d0], bad={a0, c0},
                                                extra=["--backfill-days", "30"])
        self.assertEqual(rc, 0)
        self.assertEqual(tried, [latest, d0, c0, b2, a1])  # oldest date first, highest .N first
        self.assertNotIn(a0, tried)
        self.assertIn(f"Backfill superseded: {b1}", out)
        self.assertIn(f"Backfill superseded: {a0}", out)
        self.assertIn(f"Backfill verification failed: {c0}", err)
        for t in (latest, a1, b2, d0):
            self.assertTrue(feedcache.has(state, t), t)
        for t in (a0, b0, b1, c0):
            self.assertFalse(feedcache.has(state, t), t)
        self.assertEqual(out.strip().splitlines()[-1], os.path.join(state, "releases", latest))

    def test_backfill_runs_but_exit_2_when_latest_date_fails(self):
        latest, older = self._tag(0), self._tag(1)
        rc, tried, _, _, state = self._main([latest, older], bad={latest}, extra=["--backfill-days", "30"])
        self.assertEqual(rc, 2)
        self.assertEqual(tried, [latest, older])
        self.assertTrue(feedcache.has(state, older))


if __name__ == "__main__":
    unittest.main()
