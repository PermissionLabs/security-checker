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

Same-day re-releases: if GitHub publishes vYYYY.MM.DD but never creates its
release attestation, the release workflow publishes vYYYY.MM.DD.N instead.
For each feed date the highest .N is tried first; the first tag of that date
that passes every check is used and the others are "superseded". If no tag
of the latest date verifies, the exit status is 2.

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
TAG_RE = re.compile(r"v(\d{4})\.(\d{2})\.(\d{2})(?:\.([1-9]\d?))?")  # use with fullmatch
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


def parse_tag(tag):
    """(feed date, re-release number) for a valid tag, else None.
    vYYYY.MM.DD is number 0, vYYYY.MM.DD.N is number N."""
    m = TAG_RE.fullmatch(tag or "")
    if not m:
        return None
    try:
        d = date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None
    return d, int(m.group(4) or 0)


def tags_by_date(tags):
    """{feed date: [tags, highest .N first]} for valid tags."""
    out = {}
    for t in set(tags):
        p = parse_tag(t)
        if p:
            out.setdefault(p[0], []).append(t)
    for d in out:
        out[d].sort(key=lambda t: parse_tag(t)[1], reverse=True)
    return out


def list_tags(downloader=None):
    """Tags of published releases (up to 100)."""
    import tempfile
    dl = downloader or default_downloader
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "releases.json")
        dl(f"https://api.github.com/repos/{REPO}/releases?per_page=100", p)
        with open(p) as f:
            data = json.load(f)
    return [r.get("tag_name", "") for r in data
            if isinstance(r, dict) and not r.get("draft") and parse_tag(r.get("tag_name", ""))]


def latest_date_tags(tags):
    """Tags of the newest feed date, highest .N first. (The feed date can be
    a day ahead of the UTC date, so future dates are not filtered here.)"""
    groups = tags_by_date(tags)
    if not groups:
        raise VerificationError("no release found")
    return groups[max(groups)]


def backfill_groups(tags, today, days, cached, skip=()):
    """[(feed date, [tags, highest .N first])] within the window, oldest date
    first. A date is left out when any of its tags is cached or in skip."""
    out = []
    for d, group in sorted(tags_by_date(tags).items()):
        if not 0 <= (today - d).days <= days:
            continue
        if any(t in cached or t in skip for t in group):
            continue
        out.append((d, group))
    return out


def backfill_tags(tags, today, days, cached):
    """Tags within the window that are not cached yet, oldest date first."""
    return [t for _, group in backfill_groups(tags, today, days, cached) for t in group]


def verify_release(tag, dest_root, runner=default_runner, downloader=default_downloader,
                   max_age_days=14, today=None):
    parsed = parse_tag(tag)
    if not parsed:
        raise VerificationError("invalid tag format")
    tag_date = parsed[0]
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


def verify_date(group, state, dest_root, max_age_days, verify=None):
    """Try the tags of one feed date, highest .N first, until one passes every
    check. Returns (tag, dest, record, superseded, errors); tag is None when
    none verified. Only a fully verified release is cached."""
    verify = verify or verify_release
    errors = []
    for i, t in enumerate(group):
        try:
            d, r = verify(t, dest_root, max_age_days=max_age_days)
            feedcache.add(state, os.path.join(d, "advisories.json"), r["sha256"])
        except VerificationError as e:
            errors.append((t, str(e)))
            continue
        except Exception as e:  # network errors etc.: this tag is not used
            errors.append((t, type(e).__name__))
            continue
        superseded = [x for x, _ in errors] + group[i + 1:]
        return t, d, r, superseded, []
    return None, None, None, [], errors


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--tag", help="vYYYY.MM.DD[.N] (default: latest release)")
    p.add_argument("--state-dir", default=DEFAULT_STATE, help="local state folder (releases/ and feed-cache/)")
    p.add_argument("--dest", default=None, help="release folder (default: <state-dir>/releases)")
    p.add_argument("--max-age-days", type=int, default=14)
    p.add_argument("--backfill-days", type=int, default=0,
                   help="also verify and cache every release of the last N days missing from the cache")
    a = p.parse_args(argv)
    state = os.path.expanduser(a.state_dir)
    dest_root = os.path.expanduser(a.dest or os.path.join(state, "releases"))
    today = datetime.now(timezone.utc).date()
    tags = None
    try:
        if a.tag:
            group = [a.tag]  # an explicit tag is the only candidate
        else:
            tags = list_tags()
            group = latest_date_tags(tags)
    except VerificationError as e:
        print(f"Verification failed: {e}. Stopping the check.", file=sys.stderr)
        return 2
    except Exception as e:  # network errors etc. are also a stop
        print(f"Verification failed ({type(e).__name__}). Stopping the check.", file=sys.stderr)
        return 2
    tag, dest, rec, superseded, errors = verify_date(group, state, dest_root, a.max_age_days)
    if tag:
        print(f"Verified: {rec['tag']} ({', '.join(rec['checks'])})")
        for t in superseded:
            print(f"Superseded: {t} (another release of the same date verified)")
    else:
        for t, why in errors:
            print(f"Verification failed: {t}: {why}.", file=sys.stderr)
        if a.backfill_days <= 0:
            print("Stopping the check.", file=sys.stderr)
            return 2
    if a.backfill_days > 0:
        try:
            if tags is None:
                tags = list_tags()
            todo = backfill_groups(tags, today, a.backfill_days,
                                   {t for g in tags_by_date(tags).values() for t in g if feedcache.has(state, t)},
                                   skip=group)
        except Exception as e:  # listing failure only skips the backfill
            print(f"Could not list releases for backfill ({type(e).__name__}). Only the latest release was cached.", file=sys.stderr)
            todo = []
        for d, g in todo:
            t, _, _, sup, errs = verify_date(g, state, dest_root, a.backfill_days)
            if t:
                print(f"Backfill verified: {t}")
                for x in sup:
                    print(f"Backfill superseded: {x} (another release of {d.isoformat()} verified)")
            else:  # a failed date is skipped, never cached; other dates go on
                for x, why in errs:
                    print(f"Backfill verification failed: {x} ({why}). This release was not cached.", file=sys.stderr)
    if not tag:
        print("The latest release did not verify. Stopping the check.", file=sys.stderr)
        return 2
    print(dest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
