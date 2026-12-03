"""Source registry, item construction, priority rules and text helpers."""
from __future__ import annotations

import html
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from checklib import templates
from checklib.templates import TemplateError

# --------------------------------------------------------------------------
# Source registry: tier, license and how much may be reused in the public feed.
# reuse: full  = may republish text under the license (with attribution)
#        facts = IDs, versions, dates, our own summary + link; no source text
#        link  = title and link only (discovery signal)
# --------------------------------------------------------------------------
SOURCES = {
    "ghsa": dict(name="GitHub Advisory Database (REST)", tier="primary", license="CC-BY-4.0", reuse="full",
                 attribution="GitHub Advisory Database, CC BY 4.0; titles reused, summaries rewritten"),
    "ghsa_repo": dict(name="GitHub repository advisories (AI tools)", tier="primary", license="CC-BY-4.0", reuse="full",
                      attribution="GitHub security advisories, CC BY 4.0"),
    "osv": dict(name="OSV.dev (incl. OpenSSF malicious-packages, RustSec, Go, PyPA)", tier="secondary",
                license="per-record (see NOTICE.md)", reuse="facts"),
    "cisa_kev": dict(name="CISA Known Exploited Vulnerabilities", tier="primary", license="CC0-1.0", reuse="full",
                     attribution="CISA KEV catalog (CC0)"),
    "epss": dict(name="FIRST EPSS", tier="primary", license="EPSS terms (attribution)", reuse="facts",
                 attribution="See EPSS at https://www.first.org/epss"),
    "cvelist": dict(name="CVE List V5 (cvelistV5 / CVE Services)", tier="primary", license="CVE Terms of Use",
                    reuse="facts"),
    "nvd": dict(name="NVD CVE API 2.0 (auxiliary)", tier="primary", license="NVD terms of use", reuse="facts",
                attribution="This product uses the NVD API but is not endorsed or certified by the NVD."),
    "chrome_releases": dict(name="Chrome Releases (Stable updates Atom)", tier="primary", license="unspecified",
                            reuse="facts"),
    "chrome_versionhistory": dict(name="Chrome VersionHistory API", tier="primary", license="unspecified",
                                  reuse="facts"),
    "apple_gdmf": dict(name="Apple GDMF (versions only)", tier="primary", license="unspecified", reuse="facts"),
    "nodejs_dist": dict(name="Node.js dist index", tier="primary", license="unspecified", reuse="facts"),
    "nodejs_rss": dict(name="Node.js vulnerability RSS", tier="primary", license="unspecified", reuse="link"),
    "nodejs_securitywg": dict(name="nodejs/security-wg core index", tier="primary", license="unverified",
                              reuse="facts"),
    "geeknews": dict(name="GeekNews Atom (keyword filtered)", tier="community", license="no reuse license found",
                     reuse="link"),
    "hn_algolia": dict(name="Hacker News (Algolia API)", tier="community", license="unspecified", reuse="link"),
    "kisa_boho": dict(name="KISA Boho-nara security notices RSS", tier="primary", license="KOGL not confirmed", reuse="link"),
    "blog_socket": dict(name="Socket blog", tier="secondary", license="unverified", reuse="link"),
    "blog_stepsecurity": dict(name="StepSecurity blog", tier="secondary", license="unverified", reuse="link"),
    "blog_aikido": dict(name="Aikido blog", tier="secondary", license="unverified", reuse="link"),
    "blog_snyk": dict(name="Snyk blog", tier="secondary", license="unverified", reuse="link"),
    "manual_inputs": dict(name="Manual URL inputs (inputs/manual.yaml)", tier="community", license="n/a",
                          reuse="link"),
    "endoflife_date": dict(name="endoflife.date API v1 (release lines, EOL, latest patch)", tier="secondary",
                           license="MIT", reuse="full",
                           attribution="endoflife.date contributors, MIT License"),
}

# OSV record license by ID prefix (OSV aggregates databases with different terms).
OSV_PREFIX_LICENSE = {
    "MAL": ("Apache-2.0", "full"),       # ossf/malicious-packages
    "RUSTSEC": ("CC0-1.0", "full"),
    "GO": ("CC-BY-4.0", "full"),
    "PYSEC": ("CC-BY-4.0", "full"),
    "GHSA": ("CC-BY-4.0", "full"),
}

ECOSYSTEM_MAP = {  # GHSA ecosystem -> feed ecosystem
    "npm": "npm", "pip": "PyPI", "rust": "crates.io", "go": "Go", "actions": "GitHub Actions",
    "maven": "Maven", "rubygems": "RubyGems", "composer": "Packagist", "nuget": "NuGet",
}
OSV_ECOSYSTEMS = {"npm": "npm", "PyPI": "PyPI", "crates.io": "crates.io", "Go": "Go",
                  "GitHub Actions": "GitHub Actions", "Maven": "Maven", "RubyGems": "RubyGems",
                  "Packagist": "Packagist", "NuGet": "NuGet"}
# Ecosystems whose OSV modified_id.csv is polled for new records (detail budget is shared).
OSV_COLLECT_ECOSYSTEMS = ["npm", "PyPI", "crates.io", "Go", "GitHub Actions"]
PURL_TYPE = {"npm": "npm", "PyPI": "pypi", "crates.io": "cargo", "Go": "golang", "GitHub Actions": "githubactions",
             "RubyGems": "gem", "Packagist": "composer", "NuGet": "nuget"}

ID_RE = re.compile(r"^[A-Z][A-Z0-9]*-[A-Za-z0-9._:-]+$")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b")
GHSA_RE = re.compile(r"\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b")
MAL_RE = re.compile(r"\bMAL-\d{4}-\d+\b")
VERSION_OK = re.compile(r"^[0-9A-Za-z.+_~:-]{1,64}$")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_dt(s) -> datetime | None:
    if not s:
        return None
    s = str(s).strip()
    try:
        if re.match(r"^\d{4}-\d{2}-\d{2}$", s):
            return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)
        s2 = s.replace("Z", "+00:00")
        # trim nanoseconds that fromisoformat cannot take
        s2 = re.sub(r"(\.\d{6})\d+", r"\1", s2)
        dt = datetime.fromisoformat(s2)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def clean_text(s, limit=300) -> str:
    s = html.unescape(re.sub(r"<[^>]+>", " ", str(s or "")))
    s = _CTRL.sub(" ", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[: limit - 1] + "…" if len(s) > limit else s


def https_url(u) -> str | None:
    u = (u or "").strip()
    if u.startswith("http://"):
        return None
    if not re.match(r"^https://[^\s<>\"]+$", u) or len(u) > 2000:
        return None
    return u


def safe_version(v) -> str | None:
    v = str(v or "").strip()
    return v if VERSION_OK.match(v) else None


def source_ref(source_id, url, fetched_at, modified=None, license=None, reuse=None):
    meta = SOURCES[source_id]
    ref = {
        "source_id": source_id,
        "url": url,
        "tier": meta["tier"],
        "fetched_at": iso(fetched_at),
        "source_modified_at": iso(modified),
        "license": license or meta["license"],
        "reuse": reuse or meta["reuse"],
    }
    if meta.get("attribution"):
        ref["attribution"] = meta["attribution"]
    return ref


def new_item(item_id, itype, title, now) -> dict:
    return {
        "id": item_id,
        "aliases": [],
        "type": itype,
        "status": "new",
        "title": clean_text(title) or item_id,
        "summary_ko": "",
        "tags": [],
        "affected": [],
        "severity": {"level": "unknown", "cvss": None},
        "epss": None,
        "kev": {"listed": False},
        "exploitation": "unknown",
        "priority": "normal",
        "priority_reason": "",
        "actionable": False,
        "check": [],
        "fix": [],
        "links": {"vendor": [], "discovery": []},
        "sources": [],
        "confidence": "primary",
        "published_at": None,
        "modified_at": None,
        "first_seen_at": iso(now),
        "withdrawn_at": None,
    }


def make_affected(product, ecosystem, ranges=None, versions=None, range_raw=None, range_source="none"):
    clean_ranges = []
    for r in ranges or []:
        rr = {}
        for k in ("introduced", "fixed", "last_affected"):
            if r.get(k) is not None:
                sv = safe_version(r[k])
                if sv is None:
                    rr = None
                    break
                rr[k] = sv
        if rr is not None and "introduced" in rr:
            clean_ranges.append(rr)
    clean_versions = [v for v in (safe_version(x) for x in (versions or [])) if v][:500]
    aff = {
        "product": clean_text(product, 214) or "unknown",
        "ecosystem": ecosystem,
        "ranges": clean_ranges,
        "versions": clean_versions,
        "range_source": range_source,
    }
    if range_raw:
        aff["range_raw"] = clean_text(range_raw, 300)
    ptype = PURL_TYPE.get(ecosystem)
    if ptype and re.match(r"^[A-Za-z0-9@/._~-]+$", product or ""):
        aff["purl"] = f"pkg:{ptype}/{product}"
    return aff


def _first_fixed(aff):
    fixed = [r["fixed"] for r in aff["ranges"] if r.get("fixed")]
    if not fixed:
        return None
    from checklib.versions import sort_versions, VersionError
    try:
        return sort_versions(aff["ecosystem"], fixed)[-1]
    except VersionError:
        return fixed[-1]


def attach_templates(item) -> None:
    """Fill check[] and fix[] from fixed templates only. Names that fail the
    ecosystem rule get no check (tagged 'unchecked-name')."""
    is_mal = item["type"] == "malware"
    for aff in item["affected"]:
        eco = aff["ecosystem"]
        eco_l = eco.lower()
        try:
            if eco_l in templates.ECOSYSTEM_CHECK:
                tid = templates.ECOSYSTEM_CHECK[eco_l]
                params = {"name": aff["product"]}
                argv = templates.check_argv(tid, params)
                item["check"].append({"os": "any", "template_id": tid, "params": params, "argv": argv,
                                      "vulnerable_if": f"{eco}:{aff.get('range_raw') or 'see ranges'}"[:300]})
                fixed = _first_fixed(aff)
                fix_tid, fparams = None, {"name": aff["product"]}
                if is_mal and eco_l in ("npm", "pypi"):
                    fix_tid = "npm.remove" if eco_l == "npm" else "pypi.remove"
                elif fixed:
                    fix_tid = {"npm": "npm.upgrade", "pypi": "pypi.upgrade", "crates.io": "crates.update",
                               "go": "go.get"}.get(eco_l)
                    fparams["version"] = fixed
                if fix_tid:
                    item["fix"].append({"template_id": fix_tid, "params": fparams,
                                        "argv": templates.fix_argv(fix_tid, fparams), "restart_required": False,
                                        **({"note_id": fix_tid} if fix_tid in templates.FIX_NOTES else {})})
                elif eco_l == "github actions" or not fixed:
                    item["fix"].append({"template_id": "manual", "params": {}, "argv": [], "restart_required": False,
                                        "note_id": "manual"})
            elif eco == "Chrome":
                item["check"].append({"os": "macos", "template_id": "app.chrome", "params": {},
                                      "argv": templates.check_argv("app.chrome"),
                                      "vulnerable_if": f"Chrome:{aff.get('range_raw', '')}"})
                item["fix"].append({"template_id": "manual", "params": {}, "argv": [], "restart_required": True,
                                    "note_id": "chrome.manual"})
            elif eco == "Node.js":
                item["check"].append({"os": "any", "template_id": "node.version", "params": {},
                                      "argv": templates.check_argv("node.version"),
                                      "vulnerable_if": f"Node.js:{aff.get('range_raw', '')}"})
                item["fix"].append({"template_id": "manual", "params": {}, "argv": [], "restart_required": True,
                                    "note_id": "node.manual"})
            elif eco == "macOS":
                item["check"].append({"os": "macos", "template_id": "macos.version", "params": {},
                                      "argv": templates.check_argv("macos.version"),
                                      "vulnerable_if": f"macOS:{aff.get('range_raw', '')}"})
                item["fix"].append({"template_id": "macos.softwareupdate_list", "params": {},
                                    "argv": templates.fix_argv("macos.softwareupdate_list"),
                                    "restart_required": True, "note_id": "macos.softwareupdate_list"})
        except TemplateError:
            if "unchecked-name" not in item["tags"]:
                item["tags"].append("unchecked-name")
    # de-duplicate identical fixes
    seen, fixes = set(), []
    for f in item["fix"]:
        k = (f["template_id"], tuple(f["argv"]), f.get("note_id"))
        if k not in seen:
            seen.add(k)
            fixes.append(f)
    item["fix"] = fixes


def compute_priority(item) -> None:
    cvss = (item["severity"].get("cvss") or {}).get("score")
    epss = (item.get("epss") or {}).get("score")
    if item["status"] == "withdrawn":
        item["priority"], item["priority_reason"] = "normal", "withdrawn item"
    elif item["kev"]["listed"]:
        item["priority"], item["priority_reason"] = "urgent", "listed in CISA KEV (confirmed exploitation)"
    elif item["type"] == "malware":
        item["priority"], item["priority_reason"] = "urgent", "malicious package"
    elif item["exploitation"] == "active":
        item["priority"], item["priority_reason"] = "urgent", "primary advisory reports active exploitation"
    elif cvss is not None and cvss >= 9.0:
        item["priority"], item["priority_reason"] = "high", f"CVSS {cvss} (9.0 or higher)"
    elif epss is not None and epss >= 0.1:
        item["priority"], item["priority_reason"] = "high", f"EPSS {epss:.3f} (0.1 or higher)"
    elif item["type"] == "vendor_update":
        item["priority"], item["priority_reason"] = "high", "vendor security update for a tracked product"
    else:
        reason = f"CVSS {cvss}" if cvss is not None else "below thresholds"
        item["priority"], item["priority_reason"] = "normal", reason
    item["actionable"] = (
        item["priority"] in ("urgent", "high")
        and item["status"] != "withdrawn"
        and item["confidence"] == "primary"
        and bool(item["check"])
    )


def merge_items(items: list[dict]) -> list[dict]:
    """Merge records that share any ID (id or alias). The surviving id prefers
    CVE, then GHSA, then MAL, then anything else."""
    rank = lambda i: (0 if i.startswith("CVE-") else 1 if i.startswith("GHSA-") else 2 if i.startswith("MAL-") else 3, i)
    parent = {}

    def find(x):
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    passthrough = [it for it in items if it["type"] == "vendor_update"]
    items = [it for it in items if it["type"] != "vendor_update"]
    for it in items:
        ids = [it["id"]] + it["aliases"]
        for other in ids[1:]:
            parent[find(other)] = find(ids[0])
        find(ids[0])
    groups: dict[str, list] = {}
    for it in items:
        groups.setdefault(find(it["id"]), []).append(it)
    merged = []
    for group in groups.values():
        all_ids = set()
        for it in group:
            all_ids.add(it["id"])
            all_ids.update(it["aliases"])
        all_ids = {i for i in all_ids if ID_RE.match(i)}
        best = min(all_ids, key=rank)
        # base = record from the most authoritative source (ghsa > others)
        group.sort(key=lambda it: (0 if it["sources"][0]["source_id"].startswith("ghsa") else 1))
        base = dict(group[0])
        base["id"] = best
        base["aliases"] = sorted(all_ids - {best})
        for other in group[1:]:
            seen_aff = {(a["ecosystem"], a["product"]) for a in base["affected"]}
            base["affected"] = base["affected"] + [a for a in other["affected"]
                                                   if (a["ecosystem"], a["product"]) not in seen_aff]
            base["sources"] = base["sources"] + other["sources"]
            base["tags"] = sorted(set(base["tags"]) | set(other["tags"]))
            if other["type"] == "malware":
                base["type"] = "malware"
            if base["severity"]["cvss"] is None and other["severity"]["cvss"] is not None:
                base["severity"] = other["severity"]
            for k in ("vendor", "discovery"):
                base["links"][k] = sorted(set(base["links"][k]) | set(other["links"][k]))
            for k in ("cve", "ghsa", "osv"):
                if k not in base["links"] and k in other["links"]:
                    base["links"][k] = other["links"][k]
        base["check"], base["fix"] = [], []
        attach_templates(base)
        merged.append(base)
    # Vendor updates keep their own id (CHROME-/NODE-/MACOS-); their CVE
    # aliases are "related" and must not fuse them with package advisories.
    for it in passthrough:
        it["check"], it["fix"] = [], []
        attach_templates(it)
    return merged + passthrough


# --------------------------------------------------------------------------
# Feed parsing (RSS 2.0 and Atom). Bodies with DTD entity declarations are
# rejected outright.
# --------------------------------------------------------------------------
_ATOM = "{http://www.w3.org/2005/Atom}"


def parse_feed(body: bytes) -> list[dict]:
    head = body[:4096].decode("utf-8", "replace")
    if "<!ENTITY" in head or "<!DOCTYPE" in head:
        raise ValueError("feed contains a DTD; refusing to parse")
    root = ET.fromstring(body)
    out = []
    if root.tag == f"{_ATOM}feed":
        for e in root.findall(f"{_ATOM}entry"):
            link = None
            for l in e.findall(f"{_ATOM}link"):
                if l.get("rel", "alternate") == "alternate":
                    link = l.get("href")
                    break
            out.append({
                "title": (e.findtext(f"{_ATOM}title") or ""),
                "link": link,
                "published": parse_dt(e.findtext(f"{_ATOM}published") or e.findtext(f"{_ATOM}updated")),
                "content": (e.findtext(f"{_ATOM}content") or e.findtext(f"{_ATOM}summary") or ""),
            })
    else:
        for e in root.iter("item"):
            out.append({
                "title": e.findtext("title") or "",
                "link": (e.findtext("link") or "").strip(),
                "published": parse_dt(e.findtext("pubDate") or e.findtext("{http://purl.org/dc/elements/1.1/}date")),
                "content": e.findtext("description") or "",
            })
    return out


def extract_ids(text: str) -> list[str]:
    ids = set(CVE_RE.findall(text or "")) | set(GHSA_RE.findall(text or "")) | set(MAL_RE.findall(text or ""))
    return sorted(ids)
