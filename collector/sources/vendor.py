"""Vendor sources: Chrome Releases + VersionHistory, Apple GDMF (versions
only), Node.js dist index + vulnerability RSS + security-wg core index."""
from __future__ import annotations

import re
from datetime import timedelta

from checklib.versions import VersionError, compare, node_range_to_canonical, sort_versions

from ..http import FetchError
from ..model import extract_ids, https_url, iso, make_affected, new_item, parse_dt, parse_feed, source_ref
from . import SourceResult

CHROME_ATOM = "https://chromereleases.googleblog.com/feeds/posts/default/-/Stable%20updates"
# Releases being served now, newest version first. The plain versions list also
# has builds that only a small share of users can get.
CHROME_VH = ("https://versionhistory.googleapis.com/v1/chrome/platforms/mac/channels/stable/versions/all/releases"
             "?filter=endtime=none&order_by=version%20desc&page_size=100")
CHROME_MIN_SHARE = 0.5
GDMF = "https://gdmf.apple.com/v2/pmv"
APPLE_SECURITY_PAGE = "https://support.apple.com/en-us/100100"
NODE_DIST = "https://nodejs.org/dist/index.json"
NODE_RSS = "https://nodejs.org/en/feed/vulnerability.xml"
NODE_CORE = "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json"

VENDOR_WINDOW = timedelta(days=3)
_CHROME_VER = re.compile(r"\b(\d{2,3}\.\d+\.\d+\.\d+)((?:/\.?\d+)*)")


def _expand_chrome_versions(text):
    out = set()
    for m in _CHROME_VER.finditer(text):
        base = m.group(1)
        out.add(base)
        prefix = base.rsplit(".", 1)[0]
        for alt in re.findall(r"/\.?(\d+)", m.group(2) or ""):
            out.add(f"{prefix}.{alt}")
    return out


def chrome_available_stable(releases):
    """Newest version that at least half of a fraction group is offered (that
    version or a newer one), or None. Chrome serves a version to several groups
    with separate fractions, so shares are added up per group: an early rollout
    (e.g. 0.005) is not yet "latest", because most users cannot install it."""
    by_group = {}
    for r in releases:
        ver, share = r.get("version") or "", r.get("fraction")
        if (r.get("serving") or {}).get("endTime") or not re.match(r"^\d+(\.\d+){3}$", ver):
            continue
        if isinstance(share, bool) or not isinstance(share, (int, float)) or share <= 0:
            continue
        shares = by_group.setdefault(r.get("fractionGroup"), {})
        shares[ver] = shares.get(ver, 0) + share
    available = []
    for shares in by_group.values():
        total = 0
        for ver in reversed(sort_versions(None, list(shares))):
            total += shares[ver]
            if total >= CHROME_MIN_SHARE:
                available.append(ver)
                break
    return sort_versions(None, available)[-1] if available else None


def collect_chrome(fetcher, window_start, now) -> tuple[SourceResult, SourceResult]:
    vh = SourceResult("chrome_versionhistory")
    try:
        data = fetcher.fetch(CHROME_VH, expect="json", tag="chrome_versionhistory").json()
        latest = chrome_available_stable(data.get("releases", []))
        if latest:
            vh.reference = {"chrome": {"mac_stable": latest, "source_id": "chrome_versionhistory"}}
            vh.note = f"mac stable {latest}"
        else:
            vh.status = "empty"
    except FetchError as e:
        vh.status, vh.error, vh.http_status = "error", str(e), e.status

    rel = SourceResult("chrome_releases")
    try:
        entries = parse_feed(fetcher.fetch(CHROME_ATOM, expect="xml", tag="chrome_releases").body)
    except (FetchError, ValueError) as e:
        rel.status, rel.error = "error", str(e)[:300]
        return rel, vh
    since = now - VENDOR_WINDOW
    for e in entries:
        if not e["published"] or e["published"] < min(since, window_start):
            continue
        if "desktop" not in e["title"].lower():
            continue
        content = e["content"]
        # Prefer the versions named in the "has been updated to ..." sentence;
        # posts also mention older builds.
        text = re.sub(r"<[^>]+>", " ", content)
        m = re.search(r"updated to (.{0,200})", text)
        vers = _expand_chrome_versions(m.group(1)) if m else set()
        vers = vers or _expand_chrome_versions(text)
        if not vers:
            continue
        try:
            fixed = sort_versions(None, list(vers))[0]  # lowest build listed is already patched
        except VersionError:
            continue
        cves = [c for c in extract_ids(content) if c.startswith("CVE-")]
        in_wild = bool(re.search(r"exploit[^.]{0,80}in the wild", content, re.IGNORECASE))
        link = https_url(e["link"]) or "https://chromereleases.googleblog.com/"
        item = new_item(f"CHROME-{fixed}", "vendor_update", f"Chrome Stable {fixed} desktop security update", now)
        item["aliases"] = cves[:50]
        item["affected"].append(make_affected("Google Chrome", "Chrome", [{"introduced": "0", "fixed": fixed}],
                                              range_raw=f"< {fixed}", range_source="vendor"))
        item["exploitation"] = "active" if in_wild else "unknown"
        item["severity"]["level"] = "high"
        item["links"]["vendor"] = [link]
        item["published_at"] = iso(e["published"])
        item["modified_at"] = iso(e["published"])
        item["tags"] = ["chrome", "browser", "macos"]
        item["summary_ko"] = (f"Chrome desktop Stable {fixed} security update. It fixes {len(cves)} CVE(s)"
                              + (". The announcement reports exploitation in the wild." if in_wild else ".")
                              + " Update Chrome and relaunch it.")
        item["sources"].append(source_ref("chrome_releases", link, now, e["published"]))
        rel.items.append(item)
    if not rel.items:
        rel.status = "empty"
    return rel, vh


def collect_apple_gdmf(fetcher, window_start, now) -> SourceResult:
    res = SourceResult("apple_gdmf")
    try:
        data = fetcher.fetch(GDMF, expect="json", tag="apple_gdmf").json()
    except FetchError as e:
        res.status, res.error, res.http_status = "error", str(e), e.status
        return res
    entries = (data.get("PublicAssetSets") or {}).get("macOS") or []
    versions = sorted({e.get("ProductVersion") for e in entries if re.match(r"^\d+(\.\d+){0,2}$", e.get("ProductVersion") or "")})
    if versions:
        res.reference = {"macos": {"versions": sort_versions(None, versions)[::-1], "source_id": "apple_gdmf"}}
    since = now - VENDOR_WINDOW
    for e in entries:
        ver = e.get("ProductVersion") or ""
        posted = parse_dt(e.get("PostingDate"))
        if not re.match(r"^\d+(\.\d+){0,2}$", ver) or not posted or posted < min(since, window_start):
            continue
        major = ver.split(".")[0]
        item = new_item(f"MACOS-{ver}", "vendor_update", f"macOS {ver} released", now)
        item["affected"].append(make_affected("macOS", "macOS", [{"introduced": f"{major}.0", "fixed": ver}],
                                              range_raw=f"{major}.x < {ver}", range_source="vendor"))
        item["links"]["vendor"] = [APPLE_SECURITY_PAGE]
        item["published_at"] = iso(posted)
        item["tags"] = ["macos", "os"]
        item["summary_ko"] = (f"macOS {ver} is out (per the Apple GDMF version list). See Apple's security updates "
                              f"page for details, and update if you are on the same major line ({major}.x).")
        item["sources"].append(source_ref("apple_gdmf", GDMF, now, posted))
        res.items.append(item)
    res.note = f"{len(versions)} macOS versions listed"
    if not res.items:
        res.status = "empty"
    return res


def collect_node(fetcher, window_start, now) -> list[SourceResult]:
    dist = SourceResult("nodejs_dist")
    rss = SourceResult("nodejs_rss")
    core = SourceResult("nodejs_securitywg")
    releases = []
    try:
        releases = fetcher.fetch(NODE_DIST, expect="json", tag="nodejs_dist").json()
    except FetchError as e:
        dist.status, dist.error, dist.http_status = "error", str(e), e.status
    core_entries = {}
    try:
        core_entries = fetcher.fetch(NODE_CORE, expect="json", tag="nodejs_securitywg").json()
        core.note = f"{len(core_entries)} entries"
    except FetchError as e:
        core.status, core.error = "error", str(e)
    latest, latest_sec = {}, {}
    for r in releases:
        v = (r.get("version") or "").lstrip("v")
        if not re.match(r"^\d+\.\d+\.\d+$", v):
            continue  # skip prereleases
        major = v.split(".")[0]
        if major not in latest or compare(None, v, latest[major]) > 0:
            latest[major] = v
        if r.get("security") and (major not in latest_sec or compare(None, v, latest_sec[major]) > 0):
            latest_sec[major] = v
    if releases:
        dist.reference = {"node": {"latest_by_major": latest, "latest_security_by_major": latest_sec,
                                   "source_id": "nodejs_dist"}}
    since = now - VENDOR_WINDOW
    for r in releases:
        v = (r.get("version") or "").lstrip("v")
        d = parse_dt(r.get("date"))
        if not r.get("security") or not re.match(r"^\d+\.\d+\.\d+$", v) or not d or d < min(since, window_start).replace(hour=0, minute=0, second=0):
            continue
        major = v.split(".")[0]
        cves = []
        for entry in core_entries.values() if isinstance(core_entries, dict) else []:
            patched = entry.get("patched") or ""
            try:
                if any(rng.get("introduced") == v for rng in node_range_to_canonical(patched)):
                    cves += [c for c in entry.get("cve", []) if re.match(r"^CVE-\d{4}-\d+$", c)]
            except (VersionError, ValueError):
                continue
        item = new_item(f"NODE-{v}", "vendor_update", f"Node.js v{v} security release", now)
        item["aliases"] = sorted(set(cves))[:50]
        item["affected"].append(make_affected("node", "Node.js", [{"introduced": f"{major}.0.0", "fixed": v}],
                                              range_raw=f"{major}.x < {v}", range_source="vendor"))
        item["links"]["vendor"] = [f"https://nodejs.org/en/blog/release/v{v}"]
        item["published_at"] = iso(d)
        item["tags"] = ["nodejs", "runtime"]
        item["summary_ko"] = (f"Node.js {major}.x security release v{v} is out. If you use this line, upgrade to v{v} or later"
                              + (f" ({len(set(cves))} related CVE(s))." if cves else "."))
        item["sources"].append(source_ref("nodejs_dist", NODE_DIST, now, d))
        if cves:
            item["sources"].append(source_ref("nodejs_securitywg",
                                              "https://github.com/nodejs/security-wg/tree/main/vuln/core", now))
        dist.items.append(item)
    if releases and not dist.items:
        dist.status = "empty"
    # RSS: link-only announcements (including pre-announcements)
    try:
        for e in parse_feed(fetcher.fetch(NODE_RSS, expect="xml", tag="nodejs_rss").body):
            link = https_url(e["link"])
            if not link or not e["published"] or e["published"] < now - timedelta(days=7):
                continue
            rss.signals.append({"source_id": "nodejs_rss", "title": e["title"][:300], "url": link,
                                "published_at": iso(e["published"]), "matched": ["nodejs-security"],
                                "mentioned_ids": extract_ids(e["title"]), "confidence": "confirmed",
                                "reuse": "link"})
        if not rss.signals:
            rss.status = "empty"
    except (FetchError, ValueError) as e:
        rss.status, rss.error = "error", str(e)[:300]
    return [dist, rss, core]
