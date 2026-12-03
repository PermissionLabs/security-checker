"""CLI:
  python3 -m collector run      [--date YYYY-MM-DD] [--sources a,b] [--with-nvd]
  python3 -m collector validate feed/YYYY-MM-DD.json [...]
  python3 -m collector release  --date YYYY-MM-DD [--tag vYYYY.MM.DD[.N]] [--out dist]
Exit codes: 0 ok, 1 error, 3 release: feed has no items (no release).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import date

from checklib.jsonschema_lite import validate

from . import REPO_ROOT
from .release import build, check_tag
from .run import ALL_SOURCES, collect, load_schema, summarize, write_feed


def main(argv=None):
    p = argparse.ArgumentParser(prog="collector")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--date", default=None)
    r.add_argument("--feed-dir", default=os.path.join(REPO_ROOT, "feed"))
    r.add_argument("--cache-dir", default=os.path.join(REPO_ROOT, "cache"))
    r.add_argument("--window-hours", type=int, default=36)
    r.add_argument("--sources", default=",".join(ALL_SOURCES))
    r.add_argument("--with-nvd", action="store_true")
    r.add_argument("--reuse-cache", action="store_true", help="dev: reuse cached raw responses for this date")
    r.add_argument("--use-github-token", action="store_true",
                   help="CI only: read GITHUB_TOKEN from the environment to raise the GHSA rate limit")
    v = sub.add_parser("validate")
    v.add_argument("paths", nargs="+")
    rel = sub.add_parser("release")
    rel.add_argument("--date", required=True)
    rel.add_argument("--feed-dir", default=os.path.join(REPO_ROOT, "feed"))
    rel.add_argument("--out", default=os.path.join(REPO_ROOT, "dist"))
    rel.add_argument("--tag", default=None,
                     help="release tag (default vYYYY.MM.DD); vYYYY.MM.DD.N for a same-day re-release")
    a = p.parse_args(argv)

    if a.cmd == "run":
        d = date.fromisoformat(a.date) if a.date else date.today()
        token = os.environ.get("GITHUB_TOKEN") if a.use_github_token else None
        feed = collect(d, feed_dir=a.feed_dir, cache_dir=a.cache_dir, window_hours=a.window_hours,
                       sources=[s for s in a.sources.split(",") if s], with_nvd=a.with_nvd, github_token=token,
                       reuse_cache=a.reuse_cache)
        path = write_feed(feed, a.feed_dir)
        print(summarize(feed))
        print(f"wrote {os.path.relpath(path, REPO_ROOT)}")
        return 0
    if a.cmd == "validate":
        schema = load_schema()
        bad = 0
        for path in a.paths:
            with open(path, encoding="utf-8") as f:
                doc = json.load(f)
            target = schema["$defs"]["advisories"] if doc.get("kind") == "advisories" else schema
            errs = validate(doc, target, root=schema)
            print(f"{'OK  ' if not errs else 'FAIL'} {path}")
            for e in errs[:20]:
                print(f"   {e}")
            bad += bool(errs)
        return 1 if bad else 0
    if a.cmd == "release":
        if a.tag:
            check_tag(a.tag, a.date)  # fail before reading the feed
        n, out = build(os.path.join(a.feed_dir, f"{a.date}.json"), a.out, tag=a.tag)
        if not out:
            print("no items: no release for this date")
            return 3
        print(f"release built ({n} actionable) -> {os.path.relpath(out, REPO_ROOT)}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
