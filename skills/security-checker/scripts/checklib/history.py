"""Run history and change tracking (local state only).

  <state>/runs/<YYYY-MM-DD>/<HHMMSSZ>/report.json, report.md, snapshot.json

snapshot.json holds what is needed to explain a change on the next run:
findings, the inventory index (versions per package/runtime), projects,
advisory digests and the runtime table. It stays on this machine.
"""
from __future__ import annotations

import glob
import json
import os

from .evaluate import norm_name

CAUSES = {
    "advisory_added": "new advisory added to the feed",
    "version_changed": "installed version changed",
    "project_added": "project added",
    "out_of_scope": "project no longer checked",
    "scope_added": "machine added to the check scope",
    "scope_removed": "machine no longer checked",
    "advisory_changed": "advisory updated",
    "advisory_removed": "advisory no longer in the feed (withdrawn or past the cache window)",
    "eol_reached": "runtime reached EOL",
    "runtime_data_changed": "runtime reference data changed",
    "other": "evaluation rules changed (other)",
}
RUNTIME_ADVISORIES = {"runtime-eol", "runtime-outdated", "browser-outdated", "unpinned-action"}


def inv_key(scope, project, ecosystem, package):
    return "|".join([scope, project or "-", ecosystem.lower(), norm_name(ecosystem, package)])


def build_snapshot(findings, inventory_index, projects, machine, items, advisory_keys, runtimes):
    digests = {}
    for it in items:
        key = advisory_keys.get(it["id"])
        if not key:
            continue
        fixed = sorted({f"{a.get('ecosystem')}:{a.get('product')}:{r.get('fixed')}"
                        for a in it.get("affected", []) for r in a.get("ranges", []) if r.get("fixed")})
        digests[key] = {"fixed": fixed, "severity": (it.get("severity") or {}).get("level"),
                        "kev": bool((it.get("kev") or {}).get("listed")), "priority": it.get("priority"),
                        "withdrawn": it.get("status") == "withdrawn"}
    known = sorted({i for it in items for i in [it["id"]] + list(it.get("aliases", []))})
    rt = {}
    for prod, data in sorted(((runtimes or {}).get("products") or {}).items()):
        rt[prod] = {c["cycle"]: {"eol": c.get("eol"), "latest": c.get("latest")} for c in data.get("cycles", [])}
    return {
        "snapshot_version": 1,
        "machine": machine,
        "projects": sorted(projects),
        "inventory": {k: sorted(v) for k, v in sorted(inventory_index.items())},
        "findings": {f["id"]: f for f in findings},
        "advisory_keys": dict(sorted(advisory_keys.items())),
        "advisories": dict(sorted(digests.items())),
        "known_ids": known,
        "runtimes": rt,
    }


def _versions(snapshot, f):
    return snapshot.get("inventory", {}).get(inv_key(f["scope"], f["project"], f["ecosystem"], f["package"]), [])


def _fmt(vs):
    return ", ".join(vs) if vs else "none"


def _cause(code, detail=None):
    text = CAUSES[code] + (f" ({detail})" if detail else "")
    return {"code": code, "text": text}


def _advisory_detail(a, b):
    parts = []
    if a.get("fixed") != b.get("fixed"):
        parts.append("fixed version")
    if a.get("severity") != b.get("severity"):
        parts.append(f"severity {a.get('severity')}→{b.get('severity')}")
    if a.get("kev") != b.get("kev"):
        parts.append("added to KEV" if b.get("kev") else "removed from KEV")
    if a.get("priority") != b.get("priority"):
        parts.append(f"priority {a.get('priority')}→{b.get('priority')}")
    if a.get("withdrawn") != b.get("withdrawn"):
        parts.append("withdrawn" if b.get("withdrawn") else "withdrawal reversed")
    return ", ".join(parts)


def _runtime_change(prev, cur, f):
    """Return (eol_reached, detail) by comparing runtime rows for the finding's line."""
    cyc = (f.get("detail") or {}).get("cycle")
    if not cyc:
        return False, None
    for prod in cur.get("runtimes", {}):
        if cyc in cur["runtimes"][prod] and prod in prev.get("runtimes", {}):
            a, b = prev["runtimes"][prod].get(cyc), cur["runtimes"][prod][cyc]
            if a and a != b:
                det = []
                if a.get("latest") != b.get("latest"):
                    det.append(f"latest {a.get('latest')}→{b.get('latest')}")
                if a.get("eol") != b.get("eol"):
                    det.append(f"EOL {a.get('eol')}→{b.get('eol')}")
                return False, ", ".join(det) or None
    return False, None


def explain_new(prev, cur, f):
    if f["scope"] == "project" and f["project"] not in prev.get("projects", []):
        return [_cause("project_added")]
    if f["scope"] == "machine" and not prev.get("machine"):
        return [_cause("scope_added")]
    causes = []
    if f["advisory"] not in RUNTIME_ADVISORIES and not f["advisory"].startswith(("os-", "browser-")):
        if f.get("advisories") and not set(f["advisories"]) & set(prev.get("known_ids", [])):
            causes.append(_cause("advisory_added"))
    a, b = _versions(prev, f), _versions(cur, f)
    if a != b:
        causes.append(_cause("version_changed", f"{_fmt(a)}→{_fmt(b)}"))
    if f["advisory"] == "runtime-eol" and not causes:
        causes.append(_cause("eol_reached", (f.get("detail") or {}).get("eol")))
    if not causes and f["advisory"] in cur.get("advisories", {}):
        pa = prev.get("advisories", {}).get(f["advisory"])
        if pa and pa != cur["advisories"][f["advisory"]]:
            causes.append(_cause("advisory_changed", _advisory_detail(pa, cur["advisories"][f["advisory"]])))
    if not causes and f["advisory"] == "runtime-outdated":
        _, det = _runtime_change(prev, cur, f)
        causes.append(_cause("runtime_data_changed", det))
    return causes or [_cause("other")]


def out_of_scope(cur, f):
    """A finding that disappeared because its place was not checked this run
    (project removed from the list, its folder missing, or --no-machine) is
    out of scope, not resolved: nothing says it was fixed."""
    if f["scope"] == "project" and f["project"] not in cur.get("projects", []):
        return [_cause("out_of_scope")]
    if f["scope"] == "machine" and not cur.get("machine"):
        return [_cause("scope_removed")]
    return None


def explain_resolved(prev, cur, f):
    causes = []
    a, b = _versions(prev, f), _versions(cur, f)
    if a != b:
        causes.append(_cause("version_changed", f"{_fmt(a)}→{_fmt(b)}"))
    if not causes and f["advisory"] not in RUNTIME_ADVISORIES and f.get("advisories"):
        if not set(f["advisories"]) & set(cur.get("known_ids", [])):
            causes.append(_cause("advisory_removed"))
        else:
            pa, ca = prev.get("advisories", {}).get(f["advisory"]), cur.get("advisories", {}).get(f["advisory"])
            if pa and ca and pa != ca:
                causes.append(_cause("advisory_changed", _advisory_detail(pa, ca)))
    if not causes and f["advisory"] == "runtime-outdated":
        k = inv_key(f["scope"], f["project"], f["ecosystem"], f["package"])
        if any(c["advisory"] == "runtime-eol" and inv_key(c["scope"], c["project"], c["ecosystem"], c["package"]) == k
               for c in cur.get("findings", {}).values()):
            causes.append(_cause("eol_reached", "outdated-patch finding became an EOL finding"))
    if not causes and f["advisory"] in ("runtime-eol", "runtime-outdated"):
        _, det = _runtime_change(prev, cur, f)
        causes.append(_cause("runtime_data_changed", det))
    return causes or [_cause("other")]


COUNT_KEYS = ("new", "resolved", "changed", "out_of_scope", "unchanged")
CHANGE_FIELDS = ("installed", "fixed", "priority", "severity", "kev")


def explain_changed(prev, cur, pf, cf):
    causes = []
    if pf.get("installed") != cf.get("installed"):
        causes.append(_cause("version_changed", f"{_fmt(pf.get('installed'))}→{_fmt(cf.get('installed'))}"))
    adv = []
    if pf.get("fixed") != cf.get("fixed"):
        adv.append(f"fixed {pf.get('fixed') or 'none'}→{cf.get('fixed') or 'none'}")
    if pf.get("severity") != cf.get("severity"):
        adv.append(f"severity {pf.get('severity')}→{cf.get('severity')}")
    if pf.get("kev") != cf.get("kev"):
        adv.append("added to KEV" if cf.get("kev") else "removed from KEV")
    if pf.get("priority") != cf.get("priority"):
        adv.append(f"priority {pf.get('priority')}→{cf.get('priority')}")
    if adv:
        code = "runtime_data_changed" if cf["advisory"] in ("runtime-eol", "runtime-outdated", "browser-outdated") \
            else "advisory_changed"
        causes.append(_cause(code, ", ".join(adv)))
    return causes


def diff(prev, cur):
    """Return {"compared", "counts", "entries"} with entries sorted deterministically."""
    if prev is None:
        return {"compared": False, "counts": {k: 0 for k in COUNT_KEYS}, "entries": []}
    pf, cf = prev.get("findings", {}), cur.get("findings", {})
    entries, unchanged = [], 0
    for fid in sorted(set(pf) | set(cf)):
        if fid in cf and fid not in pf:
            f, change, causes = cf[fid], "new", explain_new(prev, cur, cf[fid])
        elif fid in pf and fid not in cf:
            f = pf[fid]
            causes = out_of_scope(cur, f)
            change = "out-of-scope" if causes else "resolved"
            causes = causes or explain_resolved(prev, cur, f)
        else:
            causes = explain_changed(prev, cur, pf[fid], cf[fid])
            if not causes:
                unchanged += 1
                continue
            f, change = cf[fid], "changed"
        entries.append({"id": fid, "change": change, "scope": f["scope"], "project": f["project"],
                        "ecosystem": f["ecosystem"], "package": f["package"], "advisory": f["advisory"],
                        "priority": f["priority"], "causes": causes})
    order = {"new": 0, "changed": 1, "resolved": 2, "out-of-scope": 3}
    entries.sort(key=lambda e: (order[e["change"]], e["ecosystem"].lower(), norm_name(e["ecosystem"], e["package"]),
                                e["advisory"], e["scope"], e["project"] or "", e["id"]))
    counts = {"new": sum(e["change"] == "new" for e in entries), "resolved": sum(e["change"] == "resolved" for e in entries),
              "changed": sum(e["change"] == "changed" for e in entries),
              "out_of_scope": sum(e["change"] == "out-of-scope" for e in entries), "unchanged": unchanged}
    return {"compared": True, "counts": counts, "entries": entries}


# --------------------------------------------------------------------------
# Storage
# --------------------------------------------------------------------------
def runs_dir(state_dir):
    return os.path.join(state_dir, "runs")


def latest_run(state_dir, exclude=None):
    """Most recent run directory that has a snapshot (excluding `exclude`)."""
    paths = sorted(glob.glob(os.path.join(glob.escape(runs_dir(state_dir)), "*", "*", "snapshot.json")))
    for p in reversed(paths):
        d = os.path.dirname(p)
        if exclude and os.path.realpath(d) == os.path.realpath(exclude):
            continue
        return d
    return None


def load_snapshot(run_dir):
    with open(os.path.join(run_dir, "snapshot.json"), encoding="utf-8") as f:
        return json.load(f)


def load_report_header(run_dir):
    try:
        with open(os.path.join(run_dir, "report.json"), encoding="utf-8") as f:
            return json.load(f).get("header", {})
    except (OSError, json.JSONDecodeError):
        return {}
