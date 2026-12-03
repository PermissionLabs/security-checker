#!/usr/bin/env python3
"""Download a security-checker release and verify it. Fails closed.

Steps (all must pass, otherwise the downloaded files are deleted and the
process exits with status 2):
  1. tag format check (vYYYY.MM.DD[.N])
  2. download advisories.json, release-notes.md, SHA256SUMS from the fixed
     release URL of the fixed repository
  3. SHA256SUMS matches the downloaded files
  4. `gh release verify <tag>`             (release is immutable, has a release attestation)
  5. `gh release verify-asset <tag> <file>` (file is byte-identical to the release asset)
  6. `gh attestation verify <file> --signer-workflow <repo>/.github/workflows/release-prep.yml`
  7. advisories.json passes the JSON Schema and its repo/tag/feed_date match
  8. the release is not older than --max-age-days (default 14)
On success, writes verification.json (sha256 + checks) next to the files and
adds advisories.json to the local feed cache (<state>/feed-cache/), which
local_check.py matches against (default: last 90 days). local_check.py
refuses advisories.json without a matching record.

--backfill-days N verifies every release of the last N days that is not in
the cache yet (one GitHub API call lists the releases), each with the same
checks as above.

No data is sent anywhere except the GitHub requests needed to download and
verify the public release.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from datetime import date, datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from checklib import feedcache  # noqa: E402
from checklib.jsonschema_lite import validate  # noqa: E402
from checklib.paths import default_state_dir  # noqa: E402

REPO = "PermissionLabs/security-checker"
SIGNER_WORKFLOW = f"{REPO}/.github/workflows/release-prep.yml"
ASSETS = ("advisories.json", "release-notes.md", "SHA256SUMS")
TAG_RE = re.compile(r"^v(\d{4})\.(\d{2})\.(\d{2})(?:\.\d+)?$")
UA = "security-checker-skill/0.1"
DEFAULT_STATE = default_state_dir()
SCHEMA_PATH = os.path.join(os.path.dirname(HERE), "schema", "feed.schema.json")


class VerificationError(Exception):
    pass


def default_runner(argv):
    """Run a fixed gh argv (no shell). Returns (returncode, combined output)."""
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=120, shell=False)
        return p.returncode, (p.stdout + p.stderr)[-2000:]
    except FileNotFoundError:
        return 127, "gh not found"
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def default_downloader(url, path):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=30) as r, open(path, "wb") as f:
        data = r.read(10 * 1024 * 1024 + 1)
        if len(data) > 10 * 1024 * 1024:
            raise VerificationError("asset too large")
        f.write(data)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def list_tags(downloader=None):
    """Tags of published releases (newest first, up to 100)."""
    import tempfile
    dl = downloader or default_downloader
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "releases.json")
        dl(f"https://api.github.com/repos/{REPO}/releases?per_page=100", p)
        with open(p) as f:
            data = json.load(f)
    return [r.get("tag_name", "") for r in data if isinstance(r, dict) and TAG_RE.match(r.get("tag_name", ""))]


def backfill_tags(tags, today, days, cached):
    """Tags within the window that are not cached yet, oldest first."""
    out = []
    for t in tags:
        m = TAG_RE.match(t)
        if not m or t in cached:
            continue
        d = date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        if 0 <= (today - d).days <= days:
            out.append(t)
    return sorted(set(out))


def latest_tag(downloader=None):
    import tempfile
    dl = downloader or default_downloader
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "latest.json")
        dl(f"https://api.github.com/repos/{REPO}/releases/latest", p)
        with open(p) as f:
            return json.load(f).get("tag_name", "")


def verify_release(tag, dest_root, runner=default_runner, downloader=default_downloader,
                   max_age_days=14, today=None):
    m = TAG_RE.match(tag or "")
    if not m:
        raise VerificationError("invalid tag format")
    tag_date = date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    today = today or datetime.now(timezone.utc).date()
    if (today - tag_date).days > max_age_days:
        raise VerificationError(f"release older than {max_age_days} days")
    if shutil.which("gh") is None and runner is default_runner:
        raise VerificationError("gh CLI is required for verification (https://cli.github.com)")

    dest = os.path.join(dest_root, tag)
    if os.path.exists(dest):
        shutil.rmtree(dest)
    os.makedirs(dest, mode=0o700)
    checks = []
    try:
        for name in ASSETS:
            downloader(f"https://github.com/{REPO}/releases/download/{tag}/{name}", os.path.join(dest, name))
        # 3. checksums
        sums = {}
        with open(os.path.join(dest, "SHA256SUMS")) as f:
            for line in f:
                parts = line.split()
                if len(parts) == 2:
                    sums[parts[1]] = parts[0]
        for name in ("advisories.json", "release-notes.md"):
            if sums.get(name) != sha256_file(os.path.join(dest, name)):
                raise VerificationError(f"SHA256 mismatch for {name}")
        checks.append("sha256sums")
        # 4-6. GitHub verification (fixed argv, values validated above)
        adv = os.path.join(dest, "advisories.json")
        steps = [
            ("release_immutable", ["gh", "release", "verify", tag, "-R", REPO]),
            ("release_asset", ["gh", "release", "verify-asset", tag, adv, "-R", REPO]),
            ("attestation", ["gh", "attestation", "verify", adv, "-R", REPO, "--signer-workflow", SIGNER_WORKFLOW]),
        ]
        for label, argv in steps:
            rc, out = runner(argv)
            if rc != 0:
                raise VerificationError(f"{label} verification failed (exit {rc})")
            checks.append(label)
        # 7. schema + identity
        with open(SCHEMA_PATH, encoding="utf-8") as f:
            schema = json.load(f)
        with open(adv, encoding="utf-8") as f:
            doc = json.load(f)
        errs = validate(doc, schema["$defs"]["advisories"], root=schema)
        if errs:
            raise VerificationError("advisories.json failed schema validation")
        if doc["repo"] != REPO or doc["tag"] != tag or doc["feed_date"] != tag_date.isoformat():
            raise VerificationError("advisories.json repo/tag/date mismatch")
        checks.append("schema")
    except Exception:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    record = {"tag": tag, "repo": REPO, "sha256": sha256_file(adv), "checks": checks,
              "verified_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    with open(os.path.join(dest, "verification.json"), "w") as f:
        json.dump(record, f, indent=1)
    return dest, record


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--tag", help="vYYYY.MM.DD (default: latest release)")
    p.add_argument("--state-dir", default=DEFAULT_STATE, help="local state folder (releases/ and feed-cache/)")
    p.add_argument("--dest", default=None, help="release folder (default: <state-dir>/releases)")
    p.add_argument("--max-age-days", type=int, default=14)
    p.add_argument("--backfill-days", type=int, default=0,
                   help="also verify and cache every release of the last N days missing from the cache")
    a = p.parse_args(argv)
    state = os.path.expanduser(a.state_dir)
    dest_root = os.path.expanduser(a.dest or os.path.join(state, "releases"))
    try:
        tag = a.tag or latest_tag()
        dest, rec = verify_release(tag, dest_root, max_age_days=a.max_age_days)
        feedcache.add(state, os.path.join(dest, "advisories.json"), rec["sha256"])
    except VerificationError as e:
        print(f"Verification failed: {e}. Stopping the check.", file=sys.stderr)
        return 2
    except Exception as e:  # network errors etc. are also a stop
        print(f"Verification failed ({type(e).__name__}). Stopping the check.", file=sys.stderr)
        return 2
    print(f"Verified: {rec['tag']} ({', '.join(rec['checks'])})")
    if a.backfill_days > 0:
        today = datetime.now(timezone.utc).date()
        try:
            todo = backfill_tags(list_tags(), today, a.backfill_days,
                                 {t for t in [tag] if feedcache.has(state, t)})
        except Exception as e:  # listing failure only skips the backfill
            print(f"Could not list releases for backfill ({type(e).__name__}). Only the latest release was cached.", file=sys.stderr)
            todo = []
        for t in todo:
            if feedcache.has(state, t):
                continue
            try:
                d, r = verify_release(t, dest_root, max_age_days=a.backfill_days)
                feedcache.add(state, os.path.join(d, "advisories.json"), r["sha256"])
                print(f"Backfill verified: {t}")
            except Exception as e:  # a failed backfill release is skipped, never cached
                print(f"Backfill verification failed: {t} ({type(e).__name__}). This release was not cached.", file=sys.stderr)
    print(dest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
