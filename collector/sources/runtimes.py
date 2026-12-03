"""Runtime / OS / browser release-line table from endoflife.date (API v1).

For each product we keep, per release cycle (newest first): the EOL date or
flag, the latest patch version and its date, LTS and maintained flags. The
receiving skill uses this to report runtime-eol (line no longer supported)
and runtime-outdated (older patch than the latest in the same line).

Data: endoflife.date, MIT licensed (https://github.com/endoflife-date/endoflife.date).
"""
from __future__ import annotations

import re

from ..http import FetchError
from ..model import iso
from . import SourceResult

API = "https://endoflife.date/api/v1/products/{}/"
HTML = "https://endoflife.date/{}"
# Keep this list in sync with RUNTIME_PRODUCTS in the skill's checklib/evaluate.py.
PRODUCTS = ["python", "nodejs", "go", "eclipse-temurin", "rust", "ruby", "php", "bun", "deno", "git", "openssl",
            "macos", "ubuntu", "debian", "alpine", "fedora", "firefox"]
MAX_CYCLES = 60
_VER = re.compile(r"^[0-9A-Za-z.+_~:-]{1,64}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _date(v):
    return v if isinstance(v, str) and _DATE.match(v) else None


def normalize_product(name, data):
    """API v1 product JSON -> {"product", "url", "cycles": [...]}, or None."""
    rel = ((data or {}).get("result") or {}).get("releases") or []
    cycles = []
    for r in rel[:MAX_CYCLES]:
        cyc = r.get("name")
        if not isinstance(cyc, str) or not _VER.match(cyc):
            continue
        eol = _date(r.get("eolFrom"))
        if eol is None:
            eol = bool(r.get("isEol"))
        latest = (r.get("latest") or {}).get("name") if isinstance(r.get("latest"), dict) else None
        if not (isinstance(latest, str) and _VER.match(latest)):
            latest = None
        cycles.append({
            "cycle": cyc,
            "release_date": _date(r.get("releaseDate")),
            "eol": eol,
            "latest": latest,
            "latest_date": _date((r.get("latest") or {}).get("date")) if isinstance(r.get("latest"), dict) else None,
            "lts": bool(r.get("isLts")),
            "maintained": bool(r.get("isMaintained")),
        })
    if not cycles:
        return None
    return {"product": name, "url": HTML.format(name), "cycles": cycles}


def collect_runtimes(fetcher, now, products=None) -> SourceResult:
    res = SourceResult("endoflife_date")
    out, errors = {}, []
    for name in products or PRODUCTS:
        try:
            data = fetcher.fetch(API.format(name), expect="json", tag="endoflife_date").json()
        except (FetchError, ValueError) as e:
            errors.append(f"{name}: {e}")
            continue
        prod = normalize_product(name, data)
        if prod:
            out[name] = prod
        else:
            errors.append(f"{name}: no cycles")
    if out:
        res.extra["runtimes"] = {"source_id": "endoflife_date", "fetched_at": iso(now),
                                 "products": dict(sorted(out.items()))}
        res.items = []
        res.note = f"{len(out)} products"
    if errors:
        res.status = "partial" if out else "error"
        res.error = "; ".join(errors)[:300]
    return res
