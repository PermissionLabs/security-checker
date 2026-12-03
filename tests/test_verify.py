"""Signature/integrity verification must fail closed."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import date

from _path import ROOT, SKILL_SCRIPTS

import fetch_verify
import local_check
from fetch_verify import VerificationError, verify_release
from test_command_injection import _item

TAG = "v2026.12.03"


def make_assets(tamper_sums=False, wrong_repo=False):
    adv = {"schema_version": "1.0", "kind": "advisories",
           "repo": "someone/else" if wrong_repo else "PermissionLabs/security-checker",
           "tag": TAG, "feed_date": "2026-12-03", "generated_at": "2026-12-03T12:00:00Z",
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


def ok_runner(argv):
    return 0, "ok"


class VerifyTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dest = self.td.name

    def tearDown(self):
        self.td.cleanup()

    def run_verify(self, files, runner=ok_runner, tag=TAG, today=date(2026, 12, 3)):
        return verify_release(tag, self.dest, runner=runner, downloader=downloader_for(files), today=today)

    def test_success_writes_record(self):
        calls = []
        dest, rec = self.run_verify(make_assets(), runner=lambda a: calls.append(a) or (0, ""))
        self.assertEqual(rec["checks"], ["sha256sums", "release_immutable", "release_asset", "attestation", "schema"])
        self.assertTrue(os.path.exists(os.path.join(dest, "verification.json")))
        self.assertIn("--signer-workflow", calls[2])
        self.assertIn("PermissionLabs/security-checker/.github/workflows/release-prep.yml", calls[2])

    def _assert_stops(self, **kw):
        with self.assertRaises(VerificationError):
            self.run_verify(kw.pop("files", make_assets()), **kw)
        self.assertFalse(os.path.exists(os.path.join(self.dest, TAG)), "files must be removed on failure")

    def test_attestation_failure_stops(self):
        self._assert_stops(runner=lambda a: (1, "no attestation") if a[1] == "attestation" else (0, ""))

    def test_release_not_immutable_stops(self):
        self._assert_stops(runner=lambda a: (1, "not immutable") if a[:3] == ["gh", "release", "verify"] else (0, ""))

    def test_asset_mismatch_stops(self):
        self._assert_stops(runner=lambda a: (1, "mismatch") if a[2] == "verify-asset" else (0, ""))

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


if __name__ == "__main__":
    unittest.main()
