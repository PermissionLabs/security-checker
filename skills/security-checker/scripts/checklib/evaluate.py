"""Match an inventory against advisories and runtime tables and produce
findings with stable IDs. Pure functions: no I/O except reading package.json
for an optional npm diff suggestion.

A finding is one (scope, project, ecosystem, package, advisory). Its ID is a
hash of exactly those five values, so it does not change when the installed
or fixed version changes.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
from datetime import date

from . import templates
from .templates import TemplateError
from .versions import VersionError, compare, in_range, is_affected

HERE = os.path.dirname(os.path.abspath(__file__))
CRYPTO_DATA = os.path.join(os.path.dirname(os.path.dirname(HERE)), "data", "crypto_packages.json")

PRIORITIES = ("urgent", "high", "normal", "low")
PRIORITY_RANK = {p: i for i, p in enumerate(PRIORITIES)}
SEVERITY_RANK = {"critical": 0, "high": 1, "moderate": 2, "low": 3, "unknown": 4, None: 5}
SCOPE_RANK = {"machine": 0, "project": 1}
PACKAGE_ECOSYSTEMS = {"npm", "pypi", "crates.io", "go", "github actions", "homebrew", "maven", "rubygems",
                      "packagist"}
CATEGORIES = ("malicious-package", "dependency-vuln", "crypto-library", "runtime-eol", "runtime-outdated",
              "os-browser", "config")

# runtime name -> (endoflife.date product, ecosystem label used in findings)
RUNTIME_PRODUCTS = {
    "python": ("python", "runtime"), "node": ("nodejs", "runtime"), "go": ("go", "runtime"),
    "java": ("eclipse-temurin", "runtime"), "rust": ("rust", "runtime"), "ruby": ("ruby", "runtime"),
    "php": ("php", "runtime"), "bun": ("bun", "runtime"), "deno": ("deno", "runtime"), "git": ("git", "tool"),
    "openssl": ("openssl", "crypto"), "macos": ("macos", "os"), "ubuntu": ("ubuntu", "os"),
    "debian": ("debian", "os"), "alpine": ("alpine", "os"), "fedora": ("fedora", "os"),
    "firefox": ("firefox", "browser"), "chrome": (None, "browser"),
}
NO_DATA = {"libressl": "crypto", "openssh": "crypto", "edge": "browser", "brave": "browser", "cargo": "runtime"}
VENDOR_ECO = {"Chrome": "chrome", "macOS": "macos", "Node.js": "node"}

# CISA KEV (vendorProject, product) -> machine component (runtime name from
# machine.py). Compared case-insensitively against the "<vendor> <product>"
# string the collector stores in affected[].product. Explicit pairs only: a
# broad product such as "Apple Multiple Products" is never matched.
KEV_PRODUCTS = {
    ("apple", "macos"): "macos",
    ("apple", "safari"): "safari",
    ("google", "chrome"): "chrome",
    ("google", "chromium"): "chrome",
    ("google", "chromium v8"): "chrome",
    ("google", "chromium mojo"): "chrome",
    ("mozilla", "firefox"): "firefox",
    ("microsoft", "edge"): "edge",
    ("openssl", "openssl"): "openssl",
    ("openbsd", "openssh"): "openssh",
    ("git", "git"): "git",
    ("nodejs", "node.js"): "node",
    ("python software foundation", "python"): "python",
    ("oracle", "java se"): "java",
    ("ruby", "ruby"): "ruby",
    ("php", "php"): "php",
    ("golang", "go"): "go",
}
KEV_COMPONENT_ECO = {"safari": "browser", "edge": "browser", "openssh": "crypto"}


def norm_name(eco, name):
    eco = (eco or "").lower()
    name = str(name)
    if eco == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    if eco == "crates.io":
        return name.replace("_", "-").lower()
    if eco in ("github actions", "packagist"):
        return name.lower()
    return name


def load_crypto(path=CRYPTO_DATA):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return {(eco.lower(), norm_name(eco, n)) for eco, names in data["packages"].items() for n in names}


def stable_id(scope, project, ecosystem, package, advisory):
    raw = "\x1f".join([scope, project or "-", (ecosystem or "").lower(), norm_name(ecosystem, package), advisory])
    return "SC-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def _id_rank(i):
    return (0 if i.startswith("CVE-") else 1 if i.startswith("GHSA-") else 2 if i.startswith("MAL-") else 3, i)


def canonical_key(ids, prev_keys=None):
    """Stable advisory key for a set of IDs (id + aliases). Reuses the key a
    previous run assigned to any of these IDs so a newly added alias does not
    change finding IDs."""
    ids = sorted(set(ids))
    if prev_keys:
        for i in ids:
            if i in prev_keys:
                return prev_keys[i]
    return min(ids, key=_id_rank)


def template_consistent(item) -> bool:
    """Feed argv must equal the argv re-derived from the local template."""
    try:
        for c in item.get("check", []):
            if templates.check_argv(c["template_id"], c["params"]) != c["argv"]:
                return False
        for fx in item.get("fix", []):
            if templates.fix_argv(fx["template_id"], fx["params"]) != fx["argv"]:
                return False
    except (TemplateError, KeyError, TypeError):
        return False
    return True


# --------------------------------------------------------------------------
# Safe text helpers for suggestions
# --------------------------------------------------------------------------
def _safe_name(eco, name):
    try:
        return templates.validate_name(eco, name)
    except TemplateError:
        return None


def _safe_version(v):
    try:
        return templates.validate_version(v) if v else None
    except TemplateError:
        return None


def _cmd(tid, params):
    try:
        argv = templates.fix_argv(tid, params)
    except (TemplateError, KeyError):
        return None
    return templates.display(argv) if argv else None


# --------------------------------------------------------------------------
# Matching
# --------------------------------------------------------------------------
def _fixed_for(eco, version, aff):
    """Fixed version of the range that contains `version` (None if unknown)."""
    best = None
    for r in aff.get("ranges", []):
        if not r.get("fixed"):
            continue
        try:
            if version is None or in_range(eco, version, r):
                if best is None or compare(eco, r["fixed"], best) > 0:
                    best = r["fixed"]
        except VersionError:
            continue
    return best


class Acc:
    """Accumulates raw hits into findings keyed by stable id."""

    def __init__(self, prev_keys=None):
        self.f = {}
        self.prev_keys = prev_keys or {}
        self.advisory_keys = {}

    def add(self, *, scope, project, category, ecosystem, package, advisory, version, location, priority,
            title, fixed=None, severity=None, kev=False, epss=None, ids=(), links=(), detail=None, ctx=None):
        fid = stable_id(scope, project, ecosystem, package, advisory)
        f = self.f.get(fid)
        if f is None:
            f = self.f[fid] = {
                "id": fid, "scope": scope, "project": project, "category": category, "ecosystem": ecosystem,
                "package": package, "advisory": advisory, "advisories": set(), "installed": set(),
                "locations": set(), "fixed": None, "priority": priority, "severity": severity, "kev": False,
                "epss": None, "title": title, "links": set(), "detail": detail, "_ctx": [],
            }
        if version:
            f["installed"].add(version)
        f["locations"].add(location)
        f["advisories"].update(ids)
        f["links"].update(u for u in links if u)
        if PRIORITY_RANK[priority] < PRIORITY_RANK[f["priority"]]:
            f["priority"] = priority
        if SEVERITY_RANK.get(severity, 5) < SEVERITY_RANK.get(f["severity"], 5):
            f["severity"] = severity
        f["kev"] = f["kev"] or bool(kev)
        if epss is not None and (f["epss"] is None or epss > f["epss"]):
            f["epss"] = epss
        if fixed:
            try:
                if f["fixed"] is None or compare(ecosystem, fixed, f["fixed"]) > 0:
                    f["fixed"] = fixed
            except VersionError:
                f["fixed"] = f["fixed"] or fixed
        if category == "malicious-package" or (f["category"] != "malicious-package" and category == "crypto-library"):
            f["category"] = category
        if ctx:
            f["_ctx"].append(ctx)
        return f


def _item_meta(item):
    epss = (item.get("epss") or {}).get("score")
    links = [item.get("links", {}).get(k) for k in ("ghsa", "osv", "cve")] + list(item.get("links", {}).get("vendor", []))
    return {
        "severity": (item.get("severity") or {}).get("level"),
        "kev": bool((item.get("kev") or {}).get("listed")),
        "epss": round(epss, 4) if isinstance(epss, (int, float)) else None,
        "priority": item.get("priority") if item.get("priority") in PRIORITIES else "normal",
        "links": [u for u in links if u][:3],
        "title": item.get("title") or item["id"],
    }


def match_packages(items, inventory, acc, crypto):
    index = {}
    for item in items:
        for aff in item.get("affected", []):
            eco = aff.get("ecosystem", "")
            if eco.lower() in PACKAGE_ECOSYSTEMS:
                index.setdefault((eco.lower(), norm_name(eco, aff["product"])), []).append((item, aff))
    for scope, project, pkgs in inventory:
        for p in pkgs:
            eco_l = p["ecosystem"].lower()
            key = (eco_l, norm_name(eco_l, p["name"]))
            for item, aff in index.get(key, []):
                ver = p.get("version")
                if ver is None:
                    if item.get("type") != "malware":
                        continue
                    hit = True
                else:
                    try:
                        hit = is_affected(aff["ecosystem"], ver, aff.get("ranges"), aff.get("versions"))
                    except VersionError:
                        hit = False
                if not hit:
                    continue
                ids = [item["id"]] + list(item.get("aliases", []))
                adv = canonical_key(ids, acc.prev_keys)
                for i in ids:
                    acc.advisory_keys[i] = adv
                m = _item_meta(item)
                if item.get("type") == "malware":
                    cat, prio = "malicious-package", "urgent"
                elif key in crypto:
                    cat, prio = "crypto-library", m["priority"]
                else:
                    cat, prio = "dependency-vuln", m["priority"]
                acc.add(scope=scope, project=project, category=cat, ecosystem=p["ecosystem"], package=p["name"],
                        advisory=adv, version=ver, location=p["location"], priority=prio, title=m["title"],
                        fixed=_fixed_for(aff["ecosystem"], ver, aff), severity=m["severity"], kev=m["kev"],
                        epss=m["epss"], ids=ids, links=m["links"],
                        ctx={"kind": "package", "type": item.get("type"), "direct": p.get("direct"),
                             "location": p["location"], "path": p.get("_path")})


def match_vendor(items, machine_runtimes, acc):
    """Chrome/macOS/Node.js vendor updates against machine versions. Returns the
    set of runtime names that matched (reference-based checks skip them)."""
    matched = set()
    by_name = {}
    for r in machine_runtimes:
        by_name.setdefault(r["runtime"], []).append(r)
    for item in items:
        for aff in item.get("affected", []):
            name = VENDOR_ECO.get(aff.get("ecosystem"))
            if not name:
                continue
            for r in by_name.get(name, []):
                local = r["version"]
                ranges = aff.get("ranges") or []
                if aff["ecosystem"] in ("macOS", "Node.js") and ranges:
                    intro = ranges[0].get("introduced", "0")
                    if intro != "0" and local.split(".")[0] != intro.split(".")[0]:
                        continue
                try:
                    if not is_affected(None, local, ranges, aff.get("versions")):
                        continue
                except VersionError:
                    continue
                m = _item_meta(item)
                eco = RUNTIME_PRODUCTS[name][1]
                cat = "runtime-outdated" if name == "node" else "os-browser"
                ids = [item["id"]] + list(item.get("aliases", []))
                adv = canonical_key([item["id"]], acc.prev_keys)
                acc.advisory_keys[item["id"]] = adv
                acc.add(scope="machine", project=None, category=cat, ecosystem=eco, package=name, advisory=adv,
                        version=local, location=r["location"], priority=m["priority"], title=m["title"],
                        fixed=_fixed_for(None, local, aff), severity=m["severity"], kev=m["kev"], epss=m["epss"],
                        ids=ids, links=m["links"], ctx={"kind": "vendor", "runtime": name})
                matched.add(name)
    return matched


def _kev_key(product):
    return " ".join(str(product).lower().split())


KEV_INDEX = {_kev_key(f"{v} {p}"): c for (v, p), c in KEV_PRODUCTS.items()}


def match_kev_products(items, machine_runtimes, acc, unchecked):
    """CISA KEV items against machine components (OS, browsers, runtimes, crypto
    libraries). Conservative: a finding only when the KEV product maps to an
    installed component, a fixed version is known, and the installed version
    is below it. With no fixed version, the component is listed as not checked."""
    by_name = {}
    for r in machine_runtimes:
        by_name.setdefault(r["runtime"], []).append(r)
    for item in sorted(items, key=lambda i: i["id"]):
        if not (item.get("kev") or {}).get("listed"):
            continue
        for aff in item.get("affected", []):
            if (aff.get("ecosystem") or "").lower() != "other":
                continue
            name = KEV_INDEX.get(_kev_key(aff.get("product", "")))
            if not name:
                continue
            for r in by_name.get(name, []):
                local = r["version"]
                if not any(rg.get("fixed") for rg in aff.get("ranges") or []):
                    unchecked.append({"scope": "machine", "project": None, "what": f"{name} {local}",
                                      "reason": f"listed in CISA KEV ({item['id']}) but no fixed version is known, "
                                                "so it was not compared"})
                    continue
                fixed = _fixed_for(None, local, aff)
                try:
                    if not fixed or compare(None, local, fixed) >= 0:
                        continue
                except VersionError:
                    continue
                m = _item_meta(item)
                eco = KEV_COMPONENT_ECO.get(name) or RUNTIME_PRODUCTS[name][1]
                cat = "os-browser" if eco in ("os", "browser") else "crypto-library" if eco == "crypto" \
                    else "runtime-outdated"
                ids = [item["id"]] + list(item.get("aliases", []))
                adv = canonical_key(ids, acc.prev_keys)
                for i in ids:
                    acc.advisory_keys[i] = adv
                acc.add(scope="machine", project=None, category=cat, ecosystem=eco, package=name, advisory=adv,
                        version=local, location=r["location"], priority="urgent", title=m["title"], fixed=fixed,
                        severity=m["severity"], kev=True, epss=m["epss"], ids=ids, links=m["links"],
                        ctx={"kind": "kev", "runtime": name})


# --------------------------------------------------------------------------
# Runtime EOL / outdated
# --------------------------------------------------------------------------
def _parts(v):
    out = []
    for x in str(v).split("."):
        m = re.match(r"^(\d+)", x)
        if not m:
            break
        out.append(m.group(1).lstrip("0") or "0")
    return out


def find_cycle(cycles, version):
    vp = _parts(version)
    best = None
    for c in cycles:
        cp = _parts(c["cycle"])
        if cp and vp[:len(cp)] == cp and (best is None or len(cp) > len(_parts(best["cycle"]))):
            best = c
    return best


def is_eol(cycle, today: date):
    e = cycle.get("eol")
    if isinstance(e, bool):
        return e
    if isinstance(e, str):
        try:
            return date.fromisoformat(e) <= today
        except ValueError:
            return False
    return False


def _upgrade_target(cycles, today):
    live = [c for c in cycles if not is_eol(c, today) and c.get("latest")]
    lts = [c for c in live if c.get("lts")]
    pick = (lts or live)
    return pick[0] if pick else None  # cycles are newest first


def evaluate_runtimes(runtime_records, runtimes, reference, today, acc, unchecked, vendor_matched):
    """runtime_records: list of (scope, project, record). Produces runtime-eol,
    runtime-outdated, os-browser and crypto-library findings."""
    products = (runtimes or {}).get("products") or {}
    ref = reference or {}
    for scope, project, r in runtime_records:
        name, ver, loc = r["runtime"], r["version"], r["location"]
        if name in NO_DATA:
            unchecked.append({"scope": scope, "project": project, "what": f"{name} {ver}",
                              "reason": "no reference data (EOL or latest version)"})
            continue
        if name == "safari":
            continue  # updated together with macOS
        if name not in RUNTIME_PRODUCTS:
            continue
        product, eco = RUNTIME_PRODUCTS[name]
        is_os_browser = eco in ("os", "browser")
        is_crypto = eco == "crypto"
        eol_cat = "os-browser" if is_os_browser else "crypto-library" if is_crypto else "runtime-eol"
        out_cat = "os-browser" if is_os_browser else "crypto-library" if is_crypto else "runtime-outdated"
        cycles = (products.get(product) or {}).get("cycles") or []
        link = (products.get(product) or {}).get("url")
        common = dict(scope=scope, project=project, ecosystem=eco, package=name, location=loc,
                      links=[link] if link else [])

        if name == "chrome":
            stable = (ref.get("chrome") or {}).get("mac_stable")
            if scope == "machine" and stable and name not in vendor_matched:
                try:
                    if compare(None, ver, stable) < 0:
                        acc.add(**common, category=out_cat, advisory="browser-outdated", version=ver,
                                priority="high", title="older than Chrome Stable", fixed=stable,
                                ctx={"kind": "runtime", "runtime": name, "state": "outdated"})
                except VersionError:
                    pass
            continue

        cyc = find_cycle(cycles, ver) if cycles else None
        if not cycles:
            unchecked.append({"scope": scope, "project": project, "what": f"{name} {ver}",
                              "reason": "product not in the runtime table (see the feed runtimes section)"})
            continue
        if cyc is None:
            unchecked.append({"scope": scope, "project": project, "what": f"{name} {ver}",
                              "reason": "release line not found in the runtime table"})
            continue
        if is_eol(cyc, today):
            tgt = _upgrade_target(cycles, today)
            acc.add(**common, category=eol_cat, advisory="runtime-eol", version=ver, priority="high",
                    title=f"{name} {cyc['cycle']} line is end-of-life", fixed=(tgt or {}).get("latest"),
                    detail={"cycle": cyc["cycle"], "eol": cyc.get("eol"), "target_cycle": (tgt or {}).get("cycle")},
                    ctx={"kind": "runtime", "runtime": name, "state": "eol"})
            continue
        # outdated within the same line: only when the patch level is known
        if len(_parts(ver)) <= len(_parts(cyc["cycle"])):
            continue
        latest = cyc.get("latest")
        prio, target, title = "normal", latest, f"{name} {cyc['cycle']} line is missing the latest patch"
        if name == "macos":
            same = [v for v in (ref.get("macos") or {}).get("versions", []) if v.split(".")[0] == ver.split(".")[0]]
            if same:
                target = same[0]
            prio = "high"
        if name == "node":
            sec = ((ref.get("node") or {}).get("latest_security_by_major") or {}).get(ver.split(".")[0])
            try:
                if sec and compare(None, ver, sec) < 0:
                    prio, title = "high", f"node {cyc['cycle']} line is missing a security release"
            except VersionError:
                pass
        if is_os_browser and name != "macos":
            prio = "high"
        if (name in vendor_matched and scope == "machine") or not target:
            continue
        try:
            behind = compare(None, ver, target) < 0
        except VersionError:
            behind = False
        if behind:
            acc.add(**common, category=out_cat, advisory="runtime-outdated", version=ver, priority=prio,
                    title=title, fixed=target, detail={"cycle": cyc["cycle"], "eol": cyc.get("eol")},
                    ctx={"kind": "runtime", "runtime": name, "state": "outdated"})


def evaluate_config(project_actions, acc):
    for project, actions in project_actions:
        for a in actions:
            if re.fullmatch(r"[0-9a-f]{40}", a["ref"]):
                continue
            acc.add(scope="project", project=project, category="config", ecosystem="GitHub Actions",
                    package=a["name"], advisory="unpinned-action", version=a["ref"], location=a["location"],
                    priority="low", title="GitHub Action not pinned to a commit SHA",
                    ctx={"kind": "config"})


# --------------------------------------------------------------------------
# Suggestions (fixed templates only)
# --------------------------------------------------------------------------
LOCK_FIX = {
    "package-lock.json": "npm.upgrade", "npm-shrinkwrap.json": "npm.upgrade", "pnpm-lock.yaml": "pnpm.update",
    "yarn.lock": "yarn.up", "bun.lock": "bun.update", "uv.lock": "uv.upgrade", "poetry.lock": "poetry.update",
    "Pipfile.lock": "pipenv.update", "go.mod": "go.get", "go.sum": "go.get", "Cargo.lock": "crates.update",
    "Gemfile.lock": "bundle.update", "composer.lock": "composer.update",
}
ECO_TEMPLATE_NAME = {"pypi": "pypi", "npm": "npm", "crates.io": "crates.io", "go": "go", "maven": "maven",
                     "rubygems": "rubygems", "packagist": "packagist", "homebrew": "homebrew",
                     "github actions": "github actions"}


def _npm_diff(proj_path, name, malicious, fixed):
    if not proj_path:
        return None
    p = os.path.join(proj_path, "package.json")
    if not os.path.isfile(p) or os.path.islink(p):
        return None
    with open(p, encoding="utf-8") as f:
        before = f.read()
    rx = re.compile(r'^(\s*)"' + re.escape(name) + r'"\s*:\s*"[^"]*"(,?)\s*$', re.MULTILINE)
    if not rx.search(before):
        return None
    if malicious:
        after = re.sub(r"\n\s*\n", "\n", rx.sub("", before, count=1))
    elif fixed:
        after = rx.sub(lambda m: f'{m.group(1)}"{name}": "^{fixed}"{m.group(2)}', before, count=1)
    else:
        return None
    if after == before:
        return None
    return "".join(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                        "a/package.json", "b/package.json"))


def suggest(f):
    """Return a list of {"kind": "command"|"sentence", "text", "where", ["note"], ["diff"]}."""
    eco_l = f["ecosystem"].lower()
    tname = ECO_TEMPLATE_NAME.get(eco_l)
    name = _safe_name(tname, f["package"]) if tname else None
    fixed = _safe_version(f["fixed"])
    where = "machine" if f["scope"] == "machine" else f"project:{f['project']}"
    shown = f"`{name}`" if name else "(name hidden: contains disallowed characters)"
    out = []
    cat = f["category"]
    if cat in ("runtime-eol", "runtime-outdated", "os-browser") or eco_l in ("runtime", "os", "browser", "crypto", "tool"):
        rt = f["package"]
        if f["advisory"] == "runtime-eol":
            tgt = (f.get("detail") or {}).get("target_cycle")
            text = f"Upgrade {rt} to a supported line" + (f" (e.g. the {tgt} line, {fixed} or later)" if tgt and fixed else "")
        elif rt == "macos":
            text = f"Update macOS to {fixed} or later" if fixed else "Check for macOS updates"
            cmd = _cmd("macos.softwareupdate_list", {})
            out.append({"kind": "command", "text": cmd, "where": where,
                        "note": templates.FIX_NOTES["macos.softwareupdate_list"]})
        elif rt == "chrome":
            text = f"Update Chrome to {fixed} or later, then relaunch" if fixed else templates.FIX_NOTES["chrome.manual"]
        elif rt == "node":
            text = f"Update Node.js to {fixed} or later. " + templates.FIX_NOTES["node.manual"] if fixed else templates.FIX_NOTES["node.manual"]
        else:
            text = f"Update {rt} to {fixed} or later on the same line" if fixed else f"Check for {rt} updates"
        if f["scope"] == "project":
            text += " (also update the project's runtime pin files)"
        out.insert(0, {"kind": "sentence", "text": text, "where": where})
        return out
    if cat == "config":
        return [{"kind": "sentence", "where": where,
                 "text": f"Pin {shown} to a 40-character commit SHA instead of a tag, and keep the version as a comment"}]
    locs = sorted({c["location"] for c in f["_ctx"] if c.get("location")})
    direct = any(c.get("direct") for c in f["_ctx"])
    proj_path = next((c.get("path") for c in f["_ctx"] if c.get("path")), None)
    malicious = cat == "malicious-package"
    if malicious:
        tid, note = None, None
        if f["scope"] == "machine" and eco_l == "npm":
            tid, note = "npm.remove_global", templates.FIX_NOTES["npm.remove"]
        elif f["scope"] == "machine" and eco_l == "pypi":
            tid, note = "pypi.remove", templates.FIX_NOTES["pypi.remove"]
        elif f["scope"] == "project" and eco_l == "npm" and direct:
            tid, note = "npm.remove", templates.FIX_NOTES["npm.remove"] + " " + templates.FIX_NOTES["project.dir"]
        cmd = _cmd(tid, {"name": name}) if tid and name else None
        if cmd:
            out.append({"kind": "command", "text": cmd, "where": where, "note": note})
        else:
            out.append({"kind": "sentence", "where": where,
                        "text": f"Remove {shown} from the dependencies, regenerate the lockfile, then rotate tokens and keys on any machine where it ran"})
    elif not fixed:
        out.append({"kind": "sentence", "where": where,
                    "text": f"{shown}: no fixed version known. Check the linked advisory and consider a replacement or mitigation"})
    elif f["scope"] == "machine":
        tid = {"npm": "npm.upgrade_global", "pypi": "pypi.upgrade", "homebrew": "brew.upgrade"}.get(eco_l)
        cmd = _cmd(tid, {"name": name, "version": fixed}) if tid and name else None
        out.append({"kind": "command", "text": cmd, "where": where} if cmd else
                   {"kind": "sentence", "where": where, "text": f"Upgrade {shown} to {fixed} or later"})
    else:
        tids = sorted({LOCK_FIX[l] for l in locs if l in LOCK_FIX})
        js_transitive = eco_l == "npm" and not direct
        for tid in tids:
            if js_transitive and tid in ("npm.upgrade", "pnpm.update", "yarn.up", "bun.update"):
                continue
            cmd = _cmd(tid, {"name": name, "version": fixed}) if name else None
            if cmd:
                out.append({"kind": "command", "text": cmd, "where": where, "note": templates.FIX_NOTES["project.dir"]})
        if not out:
            if js_transitive:
                text = f"{shown} is a transitive dependency: upgrade the parent package, or pin it to {fixed} or later with overrides/resolutions"
            elif eco_l == "maven":
                text = f"Raise {shown} to {fixed} or later in the build file and refresh the lockfile (a person runs the build tool)"
            elif eco_l == "pypi":
                text = f"Raise {shown} to {fixed} or later in the requirements file"
            else:
                text = f"Upgrade {shown} to {fixed} or later"
            out.append({"kind": "sentence", "text": text, "where": where})
    if f["scope"] == "project" and eco_l == "npm" and direct and name:
        d = _npm_diff(proj_path, name, malicious, fixed)
        if d:
            out.append({"kind": "diff", "text": d, "where": where})
    return [s for s in out if s.get("text")]


def finalize(acc):
    """Turn accumulated findings into plain sorted dicts (no internal fields)."""
    out = []
    for f in acc.f.values():
        sugg = suggest(f)
        rec = {k: v for k, v in f.items() if not k.startswith("_")}
        rec["advisories"] = sorted(rec["advisories"]) if rec["advisories"] else []
        rec["installed"] = sorted(rec["installed"])
        rec["locations"] = sorted(rec["locations"])
        rec["links"] = sorted(rec["links"])[:3]
        rec["suggestions"] = sugg
        if rec["detail"] is None:
            rec.pop("detail")
        out.append(rec)
    out.sort(key=sort_key)
    return out


def sort_key(f):
    return (PRIORITY_RANK[f["priority"]], SCOPE_RANK[f["scope"]], f["project"] or "", f["ecosystem"].lower(),
            norm_name(f["ecosystem"], f["package"]), f["advisory"], f["id"])
