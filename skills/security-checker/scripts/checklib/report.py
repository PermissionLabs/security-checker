"""report.json assembly and report.md rendering.

report.md is rendered ONLY from report.json. Section order is fixed:
  Summary → Changes → Machine → Project → Fixes → Not checked
Everything is sorted deterministically; the only run timestamp lives in the
header, so the same input produces byte-identical output.
"""
from __future__ import annotations

import json
import re

from .evaluate import PRIORITIES, PRIORITY_RANK, norm_name

REPORT_VERSION = "1.1"
SCOPES = ("machine", "project")
CAT_LABEL = {"malicious-package": "malicious package", "dependency-vuln": "dependency vulnerability",
             "crypto-library": "crypto library", "runtime-eol": "runtime EOL", "runtime-outdated": "runtime outdated",
             "os-browser": "OS/browser", "config": "config"}
CHANGE_LABEL = {"new": "new", "resolved": "resolved", "changed": "changed", "out-of-scope": "out of scope"}
SOURCE_LABEL = {"config": "saved project list", "flags": "command-line flags", "none": "none saved"}


def summary(findings):
    out = {s: {p: 0 for p in PRIORITIES} for s in SCOPES}
    for f in findings:
        out[f["scope"]][f["priority"]] += 1
    out["total"] = {p: out["machine"][p] + out["project"][p] for p in PRIORITIES}
    return out


def group_actions(findings):
    """One entry per (ecosystem, package): where it is and what to do."""
    groups = {}
    for f in findings:
        if not f.get("suggestions"):
            continue
        k = (f["ecosystem"].lower(), norm_name(f["ecosystem"], f["package"]))
        g = groups.setdefault(k, {"ecosystem": f["ecosystem"], "package": f["package"], "priority": f["priority"],
                                  "categories": set(), "advisories": set(), "where": set(), "finding_ids": set(),
                                  "steps": []})
        if PRIORITY_RANK[f["priority"]] < PRIORITY_RANK[g["priority"]]:
            g["priority"] = f["priority"]
        g["categories"].add(f["category"])
        g["advisories"].add(f["advisory"])
        g["finding_ids"].add(f["id"])
        loc = "machine" if f["scope"] == "machine" else f"project:{f['project']}"
        g["where"].add(f"{loc}({', '.join(f['locations'])})")
        for s in f["suggestions"]:
            step = {k2: s[k2] for k2 in ("kind", "text", "where", "note") if s.get(k2)}
            if step not in g["steps"]:
                g["steps"].append(step)
    out = []
    for g in groups.values():
        g["categories"] = sorted(g["categories"])
        g["advisories"] = sorted(g["advisories"])
        g["where"] = sorted(g["where"])
        g["finding_ids"] = sorted(g["finding_ids"])
        g["steps"].sort(key=lambda s: (s["where"], {"command": 0, "sentence": 1, "diff": 2}[s["kind"]], s["text"]))
        out.append(g)
    out.sort(key=lambda g: (PRIORITY_RANK[g["priority"]], g["ecosystem"].lower(),
                            norm_name(g["ecosystem"], g["package"])))
    return out


def build(header, scope, findings, changes, unchecked, quarantined):
    uniq = {json.dumps(u, sort_keys=True, ensure_ascii=False): u for u in unchecked}
    unchecked = sorted(uniq.values(), key=lambda u: (u.get("scope", ""), u.get("project") or "", u["what"], u["reason"]))
    return {
        "report_version": REPORT_VERSION,
        "header": header,
        "scope": scope,
        "summary": summary(findings),
        "changes": changes,
        "findings": findings,
        "actions": group_actions(findings),
        "unchecked": unchecked,
        "quarantined": sorted(quarantined),
    }


def dumps(report) -> str:
    return json.dumps(report, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


# --------------------------------------------------------------------------
# Markdown
# --------------------------------------------------------------------------
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def esc(s, limit=160) -> str:
    """Plain text cell: no control chars, no table/markup breakers."""
    s = _CTRL.sub(" ", str(s if s is not None else ""))
    s = s.replace("\\", "\\\\").replace("|", "\\|").replace("`", "'").replace("<", "&lt;").replace(">", "&gt;")
    s = s.replace("*", "\\*").replace("_", "\\_").replace("[", "\\[").replace("]", "\\]")
    return s[: limit - 1] + "…" if len(s) > limit else s


def esc_sentence(s, limit=300) -> str:
    """Suggestion sentences are built from fixed text plus validated names
    (already wrapped in backticks); only strip what could break the layout."""
    s = _CTRL.sub(" ", str(s)).replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|")
    return s[: limit - 1] + "…" if len(s) > limit else s


def code(s, limit=200) -> str:
    s = _CTRL.sub(" ", str(s)).replace("`", "'")
    return "`" + (s[: limit - 1] + "…" if len(s) > limit else s) + "`"


def _where(scope, project):
    if scope == "machine":
        return "machine"
    return f"project:{esc(project, 80)}" if project else "project"


def _kev_epss(f):
    parts = []
    if f.get("kev"):
        parts.append("KEV")
    if f.get("epss") is not None:
        parts.append(f"EPSS {f['epss']:.3f}")
    return " · ".join(parts) or "-"


def _table(rows):
    lines = ["| Priority | Category | Package | Installed | Fixed/target | Advisory | KEV·EPSS | Location | ID |",
             "|---|---|---|---|---|---|---|---|---|"]
    for f in rows:
        lines.append("| {p} | {c} | {e} {n} | {i} | {x} | {a} | {k} | {l} | {id} |".format(
            p=f["priority"], c=CAT_LABEL[f["category"]], e=esc(f["ecosystem"]), n=code(f["package"], 80),
            i=esc(", ".join(f["installed"]) or "?", 60), x=esc(f["fixed"] or "-", 40),
            a=esc(", ".join([f["advisory"]] + [a for a in f["advisories"] if a != f["advisory"]][:2]), 80),
            k=_kev_epss(f), l=esc(", ".join(f["locations"]), 80), id=f["id"]))
    return lines


def render_md(report) -> str:
    h = report["header"]
    inp = h["input"]
    osv = inp["online_osv"]
    feeds = inp["feeds"]
    L = ["# security-checker report", ""]
    L.append(f"- Generated: {h['generated_at']} · Evaluated on: {h['evaluated_on']} · Previous run: {h.get('previous_run') or 'none'}")
    feed_txt = (f"{len(feeds)} release(s) up to {esc(feeds[-1]['label'])} (last {inp['cache_days']} days)" if feeds else "none")
    L.append(f"- Input: {'signature verified' if inp['verification'] == 'verified' else '**UNVERIFIED development input**'} · feed: {feed_txt}"
             f" · advisories: {inp['advisories']} · runtime table: {esc(inp.get('runtimes_as_of') or 'none')}")
    proj = report["scope"]["projects"]
    L.append(f"- Scope: machine {'included' if report['scope']['machine'] else 'excluded'} · projects: {len(proj)}"
             + (f" ({', '.join(esc(p, 60) for p in proj)})" if proj else "")
             + f" · project list: {SOURCE_LABEL[report['scope']['project_source']]}")
    if osv["enabled"]:
        L.append(f"- Online OSV: on — sent {osv['packages_sent']} package name/version(s) to api.osv.dev (no paths, hostnames or project names)"
                 + (f", error: {esc(osv['error'])}" if osv.get("error") else ""))
    else:
        L.append("- Online OSV: off (nothing sent)")
    L += ["", "This report only suggests. Nothing was applied. A person reviews and runs each command.", ""]

    # 1. Summary
    s = report["summary"]
    L += ["## Summary", "", "| Scope | " + " | ".join(PRIORITIES) + " | Total |", "|---|" + "---:|" * (len(PRIORITIES) + 1)]
    for scope in ("machine", "project", "total"):
        row = s[scope]
        label = {"machine": "machine", "project": "project", "total": "total"}[scope]
        L.append(f"| {label} | " + " | ".join(str(row[p]) for p in PRIORITIES) + f" | {sum(row.values())} |")
    L.append("")

    # 2. Changes
    ch = report["changes"]
    L += ["## Changes", ""]
    if not ch["compared"]:
        L += ["First run: no previous run to compare with.", ""]
    else:
        c = ch["counts"]
        L.append(f"new {c['new']} · resolved {c['resolved']} · changed {c['changed']} · out of scope {c['out_of_scope']}"
                 f" · unchanged {c['unchanged']}")
        L.append("")
        groups = {}
        for e in ch["entries"]:
            key = (e["change"], e["ecosystem"], e["package"], e["advisory"], tuple(x["text"] for x in e["causes"]))
            groups.setdefault(key, []).append(e)
        if not groups:
            L.append("No changes.")
        for (change, eco, pkg, adv, causes), es in groups.items():
            where = ", ".join(sorted(_where(e["scope"], e["project"]) for e in es))
            L.append(f"- [{CHANGE_LABEL[change]}] {esc(eco)} {code(pkg, 80)} {esc(adv, 60)} — where: {where}"
                     f" — reason: {esc('; '.join(causes), 200)}")
        L.append("")

    # 3. Machine
    fm = [f for f in report["findings"] if f["scope"] == "machine"]
    L += ["## Machine", ""]
    if not report["scope"]["machine"]:
        L += ["Not checked (--no-machine).", ""]
    elif not fm:
        L += ["No findings.", ""]
    else:
        L += _table(fm) + [""]

    # 4. Project
    L += ["## Project", ""]
    if not proj:
        L += ["No projects checked.", ""]
    for p in proj:
        rows = [f for f in report["findings"] if f["scope"] == "project" and f["project"] == p]
        L += [f"### {esc(p, 80)}", ""]
        L += (_table(rows) if rows else ["No findings."]) + [""]

    # 5. Fixes
    L += ["## Fixes", ""]
    if not report["actions"]:
        L += ["No fixes to suggest.", ""]
    for n, a in enumerate(report["actions"], 1):
        L.append(f"{n}. **[{a['priority']}] {esc(a['ecosystem'])} {code(a['package'], 80)}** "
                 f"({', '.join(CAT_LABEL[c] for c in a['categories'])}) — where: {esc('; '.join(a['where']), 300)}")
        for st in a["steps"]:
            w = st["where"] if st["where"] == "machine" else "project:" + esc(st["where"].split(":", 1)[1], 80)
            if st["kind"] == "command":
                L.append(f"   - Suggested command ({w}): {code(st['text'], 300)}")
            elif st["kind"] == "sentence":
                L.append(f"   - Suggestion ({w}): {esc_sentence(st['text'])}")
            else:
                body = _CTRL.sub(lambda m: "\n" if m.group(0) == "\n" else " ", st["text"]).replace("```", "'''")
                L += [f"   - Suggested diff ({w}):", "", "```diff", body.rstrip("\n"), "```"]
            if st.get("note"):
                L.append(f"     - Note: {esc(st['note'], 300)}")
    L.append("")

    # 6. Not checked
    L += ["## Not checked", ""]
    un = report["unchecked"]
    q = report["quarantined"]
    if not un and not q:
        L += ["None.", ""]
    else:
        L += ["| Scope | Item | Reason |", "|---|---|---|"]
        for u in un:
            L.append(f"| {_where(u.get('scope', 'machine'), u.get('project'))} | {esc(u['what'], 80)} | {esc(u['reason'], 160)} |")
        if q:
            L.append(f"| feed | {len(q)} quarantined item(s) | not evaluated: feed command differs from the local template (possible tampering): {esc(', '.join(q[:10]), 200)} |")
        L.append("")
    return "\n".join(L)
