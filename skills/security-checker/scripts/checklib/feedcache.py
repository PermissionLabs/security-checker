"""Local cache of VERIFIED advisories.json files.

Daily releases carry only that day's delta. To check a whole dependency tree
the skill keeps every verified release it has seen (default: last 90 days)
and matches against the union.

  <state>/feed-cache/index.json      {tag: {"sha256", "feed_date", "file"}}
  <state>/feed-cache/<tag>.json      byte copy of a verified advisories.json

Only files that passed fetch_verify.py (verification.json sha256 match) are
added. On load every file is re-hashed against the index; a mismatch drops
that file and is reported as "unchecked".
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from datetime import date, timedelta

from .paths import ensure_private_dir

TAG_RE = re.compile(r"^v\d{4}\.\d{2}\.\d{2}(?:\.\d+)?$")
DEFAULT_DAYS = 90


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def cache_dir(state_dir):
    return os.path.join(state_dir, "feed-cache")


def _load_index(d):
    p = os.path.join(d, "index.json")
    if not os.path.isfile(p):
        return {}
    try:
        with open(p, encoding="utf-8") as f:
            idx = json.load(f)
        return idx if isinstance(idx, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_index(d, idx):
    tmp = os.path.join(d, "index.json.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(idx, f, indent=1, sort_keys=True)
    os.replace(tmp, os.path.join(d, "index.json"))


def add(state_dir, advisories_path, expected_sha256):
    """Copy a verified advisories.json into the cache. Returns the tag."""
    if _sha(advisories_path) != expected_sha256:
        raise ValueError("advisories.json does not match its verification record")
    with open(advisories_path, encoding="utf-8") as f:
        doc = json.load(f)
    tag, feed_date = doc.get("tag", ""), doc.get("feed_date", "")
    if not TAG_RE.match(tag) or not re.match(r"^\d{4}-\d{2}-\d{2}$", feed_date):
        raise ValueError("advisories.json has no valid tag/feed_date")
    d = ensure_private_dir(cache_dir(state_dir))
    dest = os.path.join(d, f"{tag}.json")
    shutil.copyfile(advisories_path, dest)
    idx = _load_index(d)
    idx[tag] = {"sha256": expected_sha256, "feed_date": feed_date, "file": f"{tag}.json"}
    _save_index(d, idx)
    return tag


def has(state_dir, tag) -> bool:
    return tag in _load_index(cache_dir(state_dir))


def load(state_dir, today: date, days=DEFAULT_DAYS, prune=True):
    """Return (docs sorted by feed_date ascending, problems list)."""
    d = cache_dir(state_dir)
    idx = _load_index(d)
    cutoff = today - timedelta(days=days)
    docs, problems = [], []
    for tag in sorted(idx):
        ent = idx[tag]
        try:
            fd = date.fromisoformat(ent.get("feed_date", ""))
        except ValueError:
            problems.append({"what": f"feed-cache/{tag}", "reason": "index entry corrupted"})
            continue
        path = os.path.join(d, ent.get("file", ""))
        if fd < cutoff:
            if prune and os.path.isfile(path):
                os.remove(path)
            continue
        if not TAG_RE.match(tag) or not os.path.isfile(path) or _sha(path) != ent.get("sha256"):
            problems.append({"what": f"feed-cache/{tag}", "reason": "cached file does not match its verification record (skipped)"})
            continue
        try:
            with open(path, encoding="utf-8") as f:
                docs.append(json.load(f))
        except (OSError, json.JSONDecodeError):
            problems.append({"what": f"feed-cache/{tag}", "reason": "could not read cached file"})
    if prune and os.path.isdir(d):
        fresh = {k: v for k, v in idx.items() if v.get("feed_date", "") >= cutoff.isoformat()}
        if fresh.keys() != idx.keys():
            _save_index(d, fresh)
    docs.sort(key=lambda doc: (doc.get("feed_date", ""), doc.get("tag", "")))
    return docs, problems


def merge(docs):
    """Union of items across docs; for the same id the newest feed wins.
    Returns (items, reference, runtimes, feeds) where feeds lists
    {"label", "feed_date"} for the report header."""
    items, rank, reference, runtimes, feeds = {}, {}, {}, None, []
    for n, doc in enumerate(docs):  # ascending by feed_date: later overwrite earlier
        feeds.append({"label": doc.get("tag") or doc.get("feed_date", "?"), "feed_date": doc.get("feed_date", "")})
        for it in doc.get("items", []):
            items[it["id"]] = it
            rank[it["id"]] = n
        if doc.get("reference"):
            reference = doc["reference"]
        if doc.get("runtimes"):
            runtimes = doc["runtimes"]
    # The same advisory can appear under different ids on different days
    # (e.g. GHSA first, CVE later). Drop a record when a record from a newer
    # (or the same, with a smaller id) feed lists its id as an alias.
    drop = set()
    for iid, it in items.items():
        for a in it.get("aliases", []):
            if a in items and a != iid and (rank[iid], iid) > (rank[a], a) and iid not in drop:
                drop.add(a)
    out = [items[k] for k in sorted(items) if k not in drop]
    return out, reference, runtimes, feeds
