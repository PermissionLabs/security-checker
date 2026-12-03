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
    "advisory_added": "새 advisory가 피드에 추가됨",
    "version_changed": "로컬 설치 버전이 바뀜",
    "project_added": "프로젝트가 추가됨",
    "project_removed": "프로젝트가 제거됨",
    "scope_added": "점검 범위에 machine이 추가됨",
    "scope_removed": "점검 범위에서 machine이 빠짐",
    "advisory_changed": "advisory 내용이 바뀜",
    "advisory_removed": "advisory가 피드에서 빠짐(철회 또는 캐시 기간 경과)",
    "eol_reached": "런타임 EOL 도달",
    "runtime_data_changed": "런타임 기준 데이터가 바뀜",
    "other": "판정 기준 변경(기타)",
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
    return ", ".join(vs) if vs else "없음"


def _cause(code, detail=None):
    text = CAUSES[code] + (f"({detail})" if detail else "")
    return {"code": code, "text": text}


def _advisory_detail(a, b):
    parts = []
    if a.get("fixed") != b.get("fixed"):
        parts.append("fixed 버전")
    if a.get("severity") != b.get("severity"):
        parts.append(f"심각도 {a.get('severity')}→{b.get('severity')}")
    if a.get("kev") != b.get("kev"):
        parts.append("KEV 등재" if b.get("kev") else "KEV 해제")
    if a.get("priority") != b.get("priority"):
        parts.append(f"우선순위 {a.get('priority')}→{b.get('priority')}")
    if a.get("withdrawn") != b.get("withdrawn"):
        parts.append("철회" if b.get("withdrawn") else "철회 취소")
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
                    det.append(f"최신 {a.get('latest')}→{b.get('latest')}")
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


def explain_resolved(prev, cur, f):
    if f["scope"] == "project" and f["project"] not in cur.get("projects", []):
        return [_cause("project_removed")]
    if f["scope"] == "machine" and not cur.get("machine"):
        return [_cause("scope_removed")]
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
            causes.append(_cause("eol_reached", "패치 미적용 항목이 EOL 항목으로 바뀜"))
    if not causes and f["advisory"] in ("runtime-eol", "runtime-outdated"):
        _, det = _runtime_change(prev, cur, f)
        causes.append(_cause("runtime_data_changed", det))
    return causes or [_cause("other")]


CHANGE_FIELDS = ("installed", "fixed", "priority", "severity", "kev")


def explain_changed(prev, cur, pf, cf):
    causes = []
    if pf.get("installed") != cf.get("installed"):
        causes.append(_cause("version_changed", f"{_fmt(pf.get('installed'))}→{_fmt(cf.get('installed'))}"))
    adv = []
    if pf.get("fixed") != cf.get("fixed"):
        adv.append(f"fixed {pf.get('fixed') or '없음'}→{cf.get('fixed') or '없음'}")
    if pf.get("severity") != cf.get("severity"):
        adv.append(f"심각도 {pf.get('severity')}→{cf.get('severity')}")
    if pf.get("kev") != cf.get("kev"):
        adv.append("KEV 등재" if cf.get("kev") else "KEV 해제")
    if pf.get("priority") != cf.get("priority"):
        adv.append(f"우선순위 {pf.get('priority')}→{cf.get('priority')}")
    if adv:
        code = "runtime_data_changed" if cf["advisory"] in ("runtime-eol", "runtime-outdated", "browser-outdated") \
            else "advisory_changed"
        causes.append(_cause(code, ", ".join(adv)))
    return causes


def diff(prev, cur):
    """Return {"compared", "counts", "entries"} with entries sorted deterministically."""
    if prev is None:
        return {"compared": False, "counts": {"new": 0, "resolved": 0, "changed": 0, "unchanged": 0}, "entries": []}
    pf, cf = prev.get("findings", {}), cur.get("findings", {})
    entries, unchanged = [], 0
    for fid in sorted(set(pf) | set(cf)):
        if fid in cf and fid not in pf:
            f, change, causes = cf[fid], "new", explain_new(prev, cur, cf[fid])
        elif fid in pf and fid not in cf:
            f, change, causes = pf[fid], "resolved", explain_resolved(prev, cur, pf[fid])
        else:
            causes = explain_changed(prev, cur, pf[fid], cf[fid])
            if not causes:
                unchanged += 1
                continue
            f, change = cf[fid], "changed"
        entries.append({"id": fid, "change": change, "scope": f["scope"], "project": f["project"],
                        "ecosystem": f["ecosystem"], "package": f["package"], "advisory": f["advisory"],
                        "priority": f["priority"], "causes": causes})
    order = {"new": 0, "changed": 1, "resolved": 2}
    entries.sort(key=lambda e: (order[e["change"]], e["ecosystem"].lower(), norm_name(e["ecosystem"], e["package"]),
                                e["advisory"], e["scope"], e["project"] or "", e["id"]))
    counts = {"new": sum(e["change"] == "new" for e in entries), "resolved": sum(e["change"] == "resolved" for e in entries),
              "changed": sum(e["change"] == "changed" for e in entries), "unchanged": unchanged}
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
