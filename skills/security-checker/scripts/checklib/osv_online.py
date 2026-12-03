"""OPT-IN online lookup against the full OSV.dev database (off by default).

What is sent (and nothing else):
  * POST https://api.osv.dev/v1/querybatch  body: [{package: {ecosystem, name}, version}]
  * GET  https://api.osv.dev/v1/vulns/<ID>   for advisory IDs returned above
No paths, file names, project names, host names, user names or tool output
are sent. Requests carry a fixed User-Agent and no cookies or tokens.
"""
from __future__ import annotations

import json
import re
import urllib.request

from .versions import osv_ranges_to_canonical

ENDPOINT = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/{}"
UA = "security-checker-skill/0.2"
BATCH = 1000
MAX_DETAILS = 300
MAX_BYTES = 32 * 1024 * 1024
OSV_ECOSYSTEMS = {"npm": "npm", "pypi": "PyPI", "go": "Go", "crates.io": "crates.io", "maven": "Maven",
                  "rubygems": "RubyGems", "packagist": "Packagist", "github actions": "GitHub Actions"}
ID_RE = re.compile(r"^[A-Z][A-Z0-9]*-[A-Za-z0-9._:-]{1,80}$")


class OnlineError(Exception):
    pass


def _http(url, data=None):
    req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET",
                                 headers={"User-Agent": UA, "Content-Type": "application/json",
                                          "Accept": "application/json"})
    if not url.startswith("https://api.osv.dev/"):
        raise OnlineError("refusing non-OSV URL")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read(MAX_BYTES + 1)
    except Exception as e:  # noqa: BLE001 - any network failure is reported, never raised further
        raise OnlineError(type(e).__name__) from None
    if len(body) > MAX_BYTES:
        raise OnlineError("response too large")
    return json.loads(body.decode("utf-8"))


def build_queries(packages):
    """Deduplicated, sorted (ecosystem, name, version) triples -> OSV queries.
    `packages` are inventory records; only ecosystem/name/version are read."""
    triples = set()
    for p in packages:
        eco = OSV_ECOSYSTEMS.get((p.get("ecosystem") or "").lower())
        if eco and p.get("name") and p.get("version"):
            triples.add((eco, str(p["name"]), str(p["version"])))
    triples = sorted(triples)
    return triples, [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in triples]


def query(packages, http=None):
    """Return (records, meta). records: OSV vulnerability JSON objects for every
    ID matched. meta: {"packages_sent", "ids", "detail_fetched", "truncated", "error"}."""
    http = http or _http
    triples, queries = build_queries(packages)
    meta = {"packages_sent": len(queries), "ids": 0, "detail_fetched": 0, "truncated": False, "error": None,
            "by_ecosystem": {}}
    for e, _, _ in triples:
        meta["by_ecosystem"][e] = meta["by_ecosystem"].get(e, 0) + 1
    ids = set()
    try:
        for i in range(0, len(queries), BATCH):
            res = http(ENDPOINT, json.dumps({"queries": queries[i:i + BATCH]}).encode("utf-8"))
            for r in res.get("results", []):
                for v in r.get("vulns") or []:
                    if ID_RE.match(v.get("id", "")):
                        ids.add(v["id"])
        meta["ids"] = len(ids)
        records = []
        for vid in sorted(ids)[:MAX_DETAILS]:
            records.append(http(VULN_URL.format(vid)))
        meta["detail_fetched"] = len(records)
        meta["truncated"] = len(ids) > MAX_DETAILS
    except (OnlineError, ValueError) as e:
        meta["error"] = str(e)[:200]
        return [], meta
    return records, meta


_LEVEL = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "moderate", "MEDIUM": "moderate", "LOW": "low"}


def to_items(records):
    """Convert OSV records into feed-like items (subset of fields used by the
    matcher). Text fields are not copied; only IDs, ranges and severity."""
    items = []
    for rec in records:
        vid = rec.get("id", "")
        if not ID_RE.match(vid):
            continue
        aliases = sorted(a for a in rec.get("aliases", []) or [] if isinstance(a, str) and ID_RE.match(a))
        affected = []
        for aff in rec.get("affected", []) or []:
            pkg = aff.get("package") or {}
            eco = pkg.get("ecosystem", "").split(":")[0]
            if eco not in OSV_ECOSYSTEMS.values() or not pkg.get("name"):
                continue
            ranges, _ = osv_ranges_to_canonical(aff.get("ranges"))
            vers = [v for v in (aff.get("versions") or []) if isinstance(v, str)][:2000]
            affected.append({"product": pkg["name"], "ecosystem": eco, "ranges": ranges, "versions": vers})
        sev = (rec.get("database_specific") or {}).get("severity")
        level = _LEVEL.get(str(sev).upper(), "unknown")
        is_mal = vid.startswith("MAL-")
        items.append({
            "id": vid, "aliases": aliases, "type": "malware" if is_mal else "vulnerability",
            "status": "withdrawn" if rec.get("withdrawn") else "new", "title": vid,
            "affected": affected, "severity": {"level": level, "cvss": None}, "epss": None,
            "kev": {"listed": False}, "priority": "urgent" if is_mal else ("high" if level == "critical" else "normal"),
            "check": [], "fix": [], "links": {"osv": f"https://osv.dev/vulnerability/{vid}", "vendor": [],
                                               "discovery": []},
            "origin": "osv-online",
        })
    return items
