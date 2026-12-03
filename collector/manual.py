"""inputs/manual.yaml: URLs that a person found (for example on X).

Only a restricted YAML subset is accepted (stdlib has no YAML parser):

    entries:
      - url: https://x.com/example/status/1
        ids: [CVE-2026-0001, GHSA-xxxx-xxxx-xxxx]
        added: 2026-12-03

Post text is never stored. An entry is published as a signal only after every
listed ID is confirmed against a primary/structured source (CVE Services,
GHSA, OSV). Unconfirmed entries stay out of the feed.
"""
from __future__ import annotations

import re
import urllib.parse

from .http import FetchError
from .model import ID_RE, https_url, iso
from .sources import SourceResult

_KEY_RE = re.compile(r"^(?P<key>[a-z_]+):\s*(?P<val>.*)$")
ALLOWED_KEYS = {"url", "ids", "added"}
MAX_ENTRIES = 50


class ManualInputError(ValueError):
    pass


def _strip_comment(line: str) -> str:
    out, in_q = [], None
    for i, ch in enumerate(line):
        if ch in ("'", '"'):
            in_q = None if in_q == ch else (ch if in_q is None else in_q)
        if ch == "#" and in_q is None and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _scalar(v: str):
    v = v.strip()
    if v.startswith("[") and v.endswith("]"):
        return [x.strip().strip("'\"") for x in v[1:-1].split(",") if x.strip()]
    return v.strip("'\"")


def parse_manual(text: str) -> list[dict]:
    entries, cur, seen_root = [], None, False
    for n, raw in enumerate(text.splitlines(), 1):
        line = _strip_comment(raw)
        if not line.strip():
            continue
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise ManualInputError(f"line {n}: tabs are not allowed")
        if line == "entries:" or line == "entries: []":
            seen_root = True
            continue
        if not seen_root:
            raise ManualInputError(f"line {n}: expected 'entries:'")
        s = line.strip()
        if s.startswith("- "):
            cur = {}
            entries.append(cur)
            s = s[2:].strip()
        if cur is None:
            raise ManualInputError(f"line {n}: expected list item")
        m = _KEY_RE.match(s)
        if not m or m["key"] not in ALLOWED_KEYS:
            raise ManualInputError(f"line {n}: unsupported key")
        cur[m["key"]] = _scalar(m["val"])
    if len(entries) > MAX_ENTRIES:
        raise ManualInputError("too many entries")
    for e in entries:
        if not https_url(e.get("url")):
            raise ManualInputError("each entry needs an https url")
        ids = e.get("ids") or []
        if isinstance(ids, str):
            ids = [ids]
        if not ids or not all(ID_RE.match(i) for i in ids):
            raise ManualInputError("each entry needs ids: [CVE-…/GHSA-…/MAL-…]")
        e["ids"] = ids
    return entries


def _confirm(fetcher, oid) -> bool:
    q = urllib.parse.quote(oid)
    if oid.startswith("CVE-"):
        url = f"https://cveawg.mitre.org/api/cve/{q}"
    elif oid.startswith("GHSA-"):
        url = f"https://api.github.com/advisories/{q}"
    else:
        url = f"https://api.osv.dev/v1/vulns/{q}"
    try:
        fetcher.fetch(url, expect="json", tag="manual_inputs")
        return True
    except FetchError:
        return False


def collect_manual(fetcher, path, now) -> SourceResult:
    res = SourceResult("manual_inputs")
    try:
        with open(path, encoding="utf-8") as f:
            entries = parse_manual(f.read())
    except FileNotFoundError:
        res.status, res.note = "skipped", "no inputs/manual.yaml"
        return res
    except ManualInputError as e:
        res.status, res.error = "error", str(e)
        return res
    pending = 0
    for e in entries:
        if all(_confirm(fetcher, oid) for oid in e["ids"]):
            res.signals.append({"source_id": "manual_inputs", "title": "Manually added link (confirmed in primary source: "
                                + ", ".join(e["ids"])[:200] + ")", "url": e["url"], "published_at": iso(now),
                                "matched": ["manual"], "mentioned_ids": e["ids"], "confidence": "confirmed",
                                "reuse": "link"})
        else:
            pending += 1
    res.note = f"{len(entries)} entries, {pending} pending primary confirmation (not published)"
    if not res.signals:
        res.status = "empty"
    return res
