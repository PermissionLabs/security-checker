"""Structured advisory sources: GHSA, OSV, CISA KEV, EPSS, cvelistV5, NVD."""
from __future__ import annotations

import csv
import io
import json
import re
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from checklib.versions import VersionError, ghsa_range_to_canonical, osv_ranges_to_canonical

from ..http import FetchError
from ..model import (ECOSYSTEM_MAP, OSV_COLLECT_ECOSYSTEMS, OSV_ECOSYSTEMS, OSV_PREFIX_LICENSE, clean_text,
                     compute_priority, iso, make_affected, new_item, parse_dt, source_ref)
from . import SourceResult

GHSA_API = "https://api.github.com/advisories"
AI_TOOL_REPOS = ["anthropics/claude-code", "openai/codex"]
OSV_BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"
OSV_API = "https://api.osv.dev/v1/vulns/"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API = "https://api.first.org/data/v1/epss"
CVE_API = "https://cveawg.mitre.org/api/cve/"
CVE_DELTA = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

OSV_DETAIL_MAX = 2000  # hard upper bound on detail fetches per run (MAL first)
OSV_DETAIL_WORKERS = 8  # api.osv.dev's per-host interval in http.py still applies
OSV_ID_RE = re.compile(r"^[A-Z][A-Z0-9]*-[A-Za-z0-9._-]+$")
GHSA_MAX_PAGES = 3

SEVERITY_LEVEL = {"critical": "critical", "high": "high", "moderate": "moderate", "medium": "moderate",
                  "low": "low"}


def _summary_pkg(item, aff, kind):
    eco, name = aff["ecosystem"], aff["product"]
    rng = aff.get("range_raw") or "some"
    fixed = next((r["fixed"] for r in aff["ranges"] if r.get("fixed")), None)
    if kind == "malware":
        scope = f"versions {', '.join(aff['versions'][:5])}" if aff["versions"] else "all versions"
        return (f"{eco} package `{name}` ({scope}) was reported as malicious. If it is installed, remove it "
                f"and rotate tokens and keys on any machine where it was installed or run.")
    level = item["severity"]["level"]
    tail = f"Upgrade to {fixed} or later." if fixed else "No fixed version yet. Check the primary advisory."
    return f"{eco} package `{name}` has a vulnerability in versions {rng} (severity {level}). {tail}"


def _ghsa_item(adv, source_id, fetched_at, repo=None):
    ghsa_id = adv.get("ghsa_id")
    cve = adv.get("cve_id")
    is_mal = adv.get("type") == "malware"
    item = new_item(ghsa_id, "malware" if is_mal else "vulnerability", adv.get("summary") or ghsa_id, fetched_at)
    item["aliases"] = [cve] if cve else []
    for ident in adv.get("identifiers") or []:
        v = ident.get("value")
        if v and v not in item["aliases"] and v != ghsa_id and re.match(r"^[A-Z][A-Z0-9]*-", v):
            item["aliases"].append(v)
    sev = (adv.get("severity") or "").lower()
    item["severity"]["level"] = SEVERITY_LEVEL.get(sev, "unknown")
    cvss = adv.get("cvss") or {}
    if isinstance(cvss, dict) and cvss.get("score"):
        item["severity"]["cvss"] = {"score": float(cvss["score"]), "vector": cvss.get("vector_string"),
                                    "source": "ghsa"}
    for v in adv.get("vulnerabilities") or []:
        pkg = v.get("package") or {}
        eco = ECOSYSTEM_MAP.get((pkg.get("ecosystem") or "").lower(), "other")
        name = pkg.get("name") or "unknown"
        product = name if eco != "other" else f"{pkg.get('ecosystem') or 'other'}:{name}"
        raw = v.get("vulnerable_version_range") or ""
        patched = v.get("first_patched_version") or v.get("patched_versions")
        if isinstance(patched, dict):
            patched = patched.get("identifier")
        try:
            canon = ghsa_range_to_canonical(raw, patched if patched and "," not in str(patched) else None)
        except VersionError:
            canon = {"ranges": [], "versions": []}
        if is_mal and not raw:
            canon = {"ranges": [{"introduced": "0"}], "versions": []}
        item["affected"].append(make_affected(product, eco, canon["ranges"], canon["versions"],
                                              raw or ("all versions" if is_mal else None), "ghsa"))
    url = adv.get("html_url") or f"https://github.com/advisories/{ghsa_id}"
    item["links"]["ghsa"] = url
    if cve:
        item["links"]["cve"] = f"https://www.cve.org/CVERecord?id={cve}"
    item["published_at"] = iso(parse_dt(adv.get("published_at")))
    item["modified_at"] = iso(parse_dt(adv.get("updated_at")))
    if adv.get("withdrawn_at"):
        item["withdrawn_at"] = iso(parse_dt(adv["withdrawn_at"]))
        item["status"] = "withdrawn"
    epss = adv.get("epss")
    if isinstance(epss, dict) and epss.get("percentage") is not None:
        item["extra_epss"] = (float(epss["percentage"]), float(epss.get("percentile") or 0))
    eco_tags = {a["ecosystem"].lower().replace(" ", "-").replace(".", "") for a in item["affected"]}
    item["tags"] = sorted(t for t in eco_tags if re.match(r"^[a-z0-9-]+$", t))
    if repo:
        item["tags"].append("ai-tool")
    item["sources"].append(source_ref(source_id, url, fetched_at, parse_dt(adv.get("updated_at"))))
    first = item["affected"][0] if item["affected"] else None
    item["summary_ko"] = _summary_pkg(item, first, item["type"]) if first else "See the GHSA advisory."
    return item


def _next_link(headers):
    link = headers.get("link", "")
    m = re.search(r'<([^>]+)>;\s*rel="next"', link)
    return m.group(1) if m else None


def collect_ghsa(fetcher, window_start, now) -> SourceResult:
    res = SourceResult("ghsa")
    since = window_start.strftime("%Y-%m-%d")
    for adv_type in ("reviewed", "malware"):
        url = f"{GHSA_API}?type={adv_type}&per_page=100&sort=updated&direction=desc&updated=%3E%3D{since}"
        pages = 0
        while url and pages < GHSA_MAX_PAGES:
            try:
                r = fetcher.fetch(url, expect="json", tag="ghsa")
            except FetchError as e:
                res.status, res.error, res.http_status = ("partial" if res.items else "error"), str(e), e.status
                break
            pages += 1
            data = r.json()
            stop = False
            for adv in data:
                upd = parse_dt(adv.get("updated_at"))
                if upd and upd < window_start:
                    stop = True
                    continue
                res.items.append(_ghsa_item(adv, "ghsa", now))
            url = None if stop else _next_link(r.headers)
            if url and pages >= GHSA_MAX_PAGES:
                res.truncated = True
    if not res.items and res.status == "ok":
        res.status = "empty"
    return res


def collect_ghsa_repos(fetcher, window_start, now) -> SourceResult:
    res = SourceResult("ghsa_repo")
    errors = []
    for repo in AI_TOOL_REPOS:
        url = f"https://api.github.com/repos/{repo}/security-advisories?per_page=30&sort=updated&direction=desc"
        try:
            data = fetcher.fetch(url, expect="json", tag="ghsa_repo").json()
        except FetchError as e:
            errors.append(f"{repo}: {e}")
            continue
        for adv in data:
            upd = parse_dt(adv.get("updated_at"))
            if adv.get("state") not in (None, "published") or (upd and upd < window_start):
                continue
            res.items.append(_ghsa_item(adv, "ghsa_repo", now, repo=repo))
    if errors:
        res.status = "partial" if len(errors) < len(AI_TOOL_REPOS) else "error"
        res.error = "; ".join(errors)[:300]
    elif not res.items:
        res.status = "empty"
    return res


# --------------------------------------------------------------------------
def _osv_item(rec, now):
    oid = rec["id"]
    prefix = oid.split("-")[0]
    lic, reuse = OSV_PREFIX_LICENSE.get(prefix, ("see OSV data sources", "facts"))
    is_mal = prefix == "MAL"
    title = rec.get("summary") if reuse == "full" and rec.get("summary") else f"{oid}"
    item = new_item(oid, "malware" if is_mal else "vulnerability", title, now)
    item["aliases"] = [a for a in rec.get("aliases", []) if re.match(r"^[A-Z][A-Z0-9]*-[A-Za-z0-9._:-]+$", a)][:50]
    for aff in rec.get("affected", []):
        pkg = aff.get("package") or {}
        eco = OSV_ECOSYSTEMS.get(pkg.get("ecosystem", "").split(":")[0], "other")
        name = pkg.get("name") or "unknown"
        ranges, unsupported = osv_ranges_to_canonical(aff.get("ranges"))
        versions = aff.get("versions") or []
        raw = None
        if ranges:
            raw = "; ".join(">=" + r["introduced"] + (f", <{r['fixed']}" if r.get("fixed") else "")
                            + (f", <={r['last_affected']}" if r.get("last_affected") else "") for r in ranges)[:300]
        elif versions:
            raw = f"{len(versions)} listed versions"
        elif unsupported:
            raw = f"unsupported range types: {','.join(sorted(set(unsupported)))}"
        if len(versions) > 500:  # too many to list: treat as all versions (errs toward reporting)
            ranges, versions, raw = [{"introduced": "0"}], [], f"all versions ({len(aff['versions'])} listed)"
        item["affected"].append(make_affected(name if eco != "other" else f"{pkg.get('ecosystem')}:{name}",
                                              eco, ranges, versions, raw, "osv"))
    url = f"https://osv.dev/vulnerability/{oid}"
    item["links"]["osv"] = url
    for a in item["aliases"]:
        if a.startswith("CVE-"):
            item["links"]["cve"] = f"https://www.cve.org/CVERecord?id={a}"
        if a.startswith("GHSA-"):
            item["links"]["ghsa"] = f"https://github.com/advisories/{a}"
    item["published_at"] = iso(parse_dt(rec.get("published")))
    item["modified_at"] = iso(parse_dt(rec.get("modified")))
    if rec.get("withdrawn"):
        item["withdrawn_at"] = iso(parse_dt(rec["withdrawn"]))
        item["status"] = "withdrawn"
    item["tags"] = sorted({a["ecosystem"].lower().replace(" ", "-").replace(".", "") for a in item["affected"]})
    item["sources"].append(source_ref("osv", url, now, parse_dt(rec.get("modified")), license=lic, reuse=reuse))
    first = item["affected"][0] if item["affected"] else None
    item["summary_ko"] = _summary_pkg(item, first, item["type"]) if first else "See the OSV record."
    return item


def _fetch_osv_detail(fetcher, oid):
    """Fetch one OSV record. Retries once on a 5xx or network error/timeout.
    Returns (record, None) or (None, error text); never raises."""
    for attempt in (1, 2):
        try:
            return fetcher.fetch(OSV_API + urllib.parse.quote(oid), expect="json", tag="osv").json(), None
        except FetchError as e:
            if attempt == 1 and (e.status is None or e.status >= 500):
                continue
            return None, str(e)
        except ValueError as e:  # bad JSON
            return None, f"bad JSON: {type(e).__name__}"
    return None, "unreachable"


def collect_osv(fetcher, window_start, now) -> SourceResult:
    res = SourceResult("osv")
    mal_ids, other_ids, errors = [], [], []
    for eco in OSV_COLLECT_ECOSYSTEMS:
        url = f"{OSV_BUCKET}/{urllib.parse.quote(eco)}/modified_id.csv"
        try:
            r = fetcher.fetch(url, range_bytes=128 * 1024, tag="osv")
        except FetchError as e:
            errors.append(f"{eco}: {e}")
            continue
        text = r.text()
        lines = text.splitlines()
        if r.status == 206 and lines:
            lines = lines[:-1]  # last line may be cut by the byte range
        for row in csv.reader(io.StringIO("\n".join(lines))):
            if len(row) != 2:
                continue
            ts, oid = parse_dt(row[0]), row[1].strip()
            if ts is None or ts < window_start:
                break  # file is sorted newest first
            if oid.startswith("MAL-"):
                mal_ids.append(oid)
            elif not oid.startswith("GHSA-"):  # GHSA records come from the GHSA source
                other_ids.append(oid)
    ids = [oid for oid in dict.fromkeys(mal_ids + other_ids) if OSV_ID_RE.match(oid)]
    selected = ids[:OSV_DETAIL_MAX]
    skipped = len(ids) - len(selected)
    with ThreadPoolExecutor(max_workers=OSV_DETAIL_WORKERS) as pool:
        fetched = list(pool.map(lambda oid: _fetch_osv_detail(fetcher, oid), selected))
    failed = 0
    for oid, (rec, err) in zip(selected, fetched):  # keeps the CSV order, so output is deterministic
        if err is not None:
            failed += 1
            errors.append(f"{oid}: {err}")
            continue
        res.items.append(_osv_item(rec, now))
    res.truncated = skipped > 0
    res.note = (f"window ids: MAL={len(mal_ids)}, other={len(other_ids)}, "
                f"detail-fetched={len(selected) - failed}, failed={failed}, skipped={skipped}")
    if errors:
        res.status = "partial" if res.items else "error"
        res.error = "; ".join(errors)[:300]
    elif not res.items:
        res.status = "empty"
    elif res.truncated:
        res.status = "partial"
    return res


# --------------------------------------------------------------------------
def collect_kev(fetcher, window_start, now) -> SourceResult:
    res = SourceResult("cisa_kev")
    try:
        data = fetcher.fetch(KEV_URL, expect="json", tag="cisa_kev").json()
    except FetchError as e:
        res.status, res.error, res.http_status = "error", str(e), e.status
        return res
    kev_map = {}
    for v in data.get("vulnerabilities", []):
        cve = v.get("cveID")
        if not cve:
            continue
        kev_map[cve] = v
        added = parse_dt(v.get("dateAdded"))
        if added and added >= window_start.replace(hour=0, minute=0, second=0):
            vendor, product = clean_text(v.get("vendorProject"), 100), clean_text(v.get("product"), 100)
            item = new_item(cve, "vulnerability", v.get("vulnerabilityName") or cve, now)
            item["affected"].append(make_affected(f"{vendor} {product}", "other", range_source="kev"))
            item["links"]["cve"] = f"https://www.cve.org/CVERecord?id={cve}"
            item["exploitation"] = "active"
            item["published_at"] = iso(added)
            item["summary_ko"] = (f"CISA has confirmed active exploitation of this vulnerability ({vendor} {product}). "
                                  f"Patch as the vendor advises. US federal due date: {v.get('dueDate', 'not given')}.")
            item["tags"] = ["kev"]
            item["sources"].append(source_ref("cisa_kev", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                                              now, added))
            res.items.append(item)
    res.extra["kev_map"] = kev_map
    res.note = f"catalog {data.get('catalogVersion', '?')}, {len(kev_map)} entries"
    if not res.items:
        res.status = "empty"
    return res


def apply_kev(items, kev_map):
    for it in items:
        for cid in [it["id"]] + it["aliases"]:
            v = kev_map.get(cid)
            if v:
                kev = {"listed": True}
                for src, dst in (("dateAdded", "date_added"), ("dueDate", "due_date")):
                    if re.match(r"^\d{4}-\d{2}-\d{2}$", v.get(src) or ""):
                        kev[dst] = v[src]
                if v.get("knownRansomwareCampaignUse") in ("Known", "Unknown"):
                    kev["ransomware"] = v["knownRansomwareCampaignUse"]
                it["kev"] = kev
                it["exploitation"] = "active"
                break


def collect_epss(fetcher, items, now) -> SourceResult:
    res = SourceResult("epss")
    cves = sorted({c for it in items for c in [it["id"]] + it["aliases"] if c.startswith("CVE-")})
    scores = {}
    errors = []
    for i in range(0, len(cves), 50):
        chunk = cves[i:i + 50]
        try:
            data = fetcher.fetch(f"{EPSS_API}?cve={','.join(chunk)}", expect="json", tag="epss").json()
        except FetchError as e:
            errors.append(str(e))
            continue
        for row in data.get("data", []):
            try:
                scores[row["cve"]] = {"score": float(row["epss"]), "percentile": float(row["percentile"]),
                                      "date": row["date"]}
            except (KeyError, ValueError):
                continue
    for it in items:
        for cid in [it["id"]] + it["aliases"]:
            if cid in scores:
                it["epss"] = scores[cid]
                break
        fallback = it.pop("extra_epss", None)
        if it["epss"] is None and fallback:
            # EPSS value embedded in the GHSA record (snapshot as of fetch time)
            it["epss"] = {"score": fallback[0], "percentile": fallback[1], "date": now.date().isoformat()}
    res.note = f"queried {len(cves)} CVEs, scored {len(scores)}"
    res.extra["scored"] = len(scores)
    if errors:
        res.status, res.error = ("partial" if scores else "error"), "; ".join(errors)[:300]
    elif not cves:
        res.status, res.note = "empty", "no CVE ids to score"
    return res


def collect_cvelist(fetcher, items, now, cap=25) -> SourceResult:
    """Use CNA records to fill published date / CVSS for items from non-package
    sources (KEV, vendor updates) and record the delta size for monitoring."""
    res = SourceResult("cvelist")
    try:
        delta = fetcher.fetch(CVE_DELTA, expect="json", tag="cvelist").json()
        res.note = f"delta: new={len(delta.get('new', []))}, updated={len(delta.get('updated', []))}"
    except (FetchError, json.JSONDecodeError) as e:
        res.note = f"delta unavailable: {e}"
    targets = [it for it in items if it["id"].startswith("CVE-") and
               (it["published_at"] is None or it["severity"]["cvss"] is None)
               and not any(s["source_id"].startswith("ghsa") for s in it["sources"])]
    enriched, errors = 0, []
    for it in targets[:cap]:
        try:
            rec = fetcher.fetch(CVE_API + it["id"], expect="json", tag="cvelist").json()
        except FetchError as e:
            errors.append(f"{it['id']}: {e}")
            continue
        meta = rec.get("cveMetadata") or {}
        if it["published_at"] is None:
            it["published_at"] = iso(parse_dt(meta.get("datePublished")))
        if it["severity"]["cvss"] is None:
            for m in ((rec.get("containers") or {}).get("cna") or {}).get("metrics", []):
                for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
                    if key in m and m[key].get("baseScore") is not None:
                        it["severity"]["cvss"] = {"score": float(m[key]["baseScore"]),
                                                  "vector": m[key].get("vectorString"), "source": "cve_cna"}
                        sev = (m[key].get("baseSeverity") or "").lower()
                        it["severity"]["level"] = SEVERITY_LEVEL.get(sev, it["severity"]["level"])
                        break
                if it["severity"]["cvss"]:
                    break
        it["sources"].append(source_ref("cvelist", f"https://www.cve.org/CVERecord?id={it['id']}", now,
                                        parse_dt(meta.get("dateUpdated"))))
        enriched += 1
    res.truncated = len(targets) > cap
    res.note = f"{res.note or ''}; enriched {enriched}/{min(len(targets), cap)} items".lstrip("; ")
    res.extra["requests_enriched"] = enriched
    if errors:
        res.status, res.error = ("partial" if enriched else "error"), "; ".join(errors)[:300]
    elif not targets:
        res.status = "empty"
    return res


def collect_nvd(fetcher, items, now, enabled=False, cap=3) -> SourceResult:
    res = SourceResult("nvd")
    if not enabled:
        res.status, res.note = "skipped", "auxiliary source; enable with --with-nvd"
        return res
    targets = [it for it in items if it["id"].startswith("CVE-") and it["severity"]["cvss"] is None][:cap]
    errors = []
    for it in targets:
        try:
            data = fetcher.fetch(f"{NVD_API}?cveId={it['id']}", expect="json", tag="nvd").json()
        except FetchError as e:
            errors.append(str(e))
            continue
        for v in data.get("vulnerabilities", []):
            metrics = (v.get("cve") or {}).get("metrics") or {}
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
                for m in metrics.get(key, []):
                    d = m.get("cvssData") or {}
                    if d.get("baseScore") is not None:
                        it["severity"]["cvss"] = {"score": float(d["baseScore"]), "vector": d.get("vectorString"),
                                                  "source": "nvd"}
                        break
                if it["severity"]["cvss"]:
                    break
        it["sources"].append(source_ref("nvd", f"https://nvd.nist.gov/vuln/detail/{it['id']}", now))
    if errors:
        res.status, res.error = "partial", "; ".join(errors)[:300]
    elif not targets:
        res.status = "empty"
    return res


def finalize(items):
    for it in items:
        it.pop("extra_epss", None)
        compute_priority(it)
