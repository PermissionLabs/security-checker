"""report.json assembly and report.md rendering.

report.md is rendered ONLY from report.json. Section order is fixed:
  요약 → 변경 사항 → Machine → Project → 조치 제안 → 점검하지 못한 것
Everything is sorted deterministically; the only run timestamp lives in the
header, so the same input produces byte-identical output.
"""
from __future__ import annotations

import json
import re

from .evaluate import PRIORITIES, PRIORITY_RANK, norm_name

REPORT_VERSION = "1.0"
SCOPES = ("machine", "project")
CAT_KO = {"malicious-package": "악성 패키지", "dependency-vuln": "의존성 취약점", "crypto-library": "암호화 라이브러리",
          "runtime-eol": "런타임 EOL", "runtime-outdated": "런타임 패치 미적용", "os-browser": "OS·브라우저",
          "config": "설정"}
CHANGE_KO = {"new": "새로 생김", "resolved": "해결됨", "changed": "바뀜"}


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
    return "machine" if scope == "machine" else f"project:{esc(project, 80)}"


def _kev_epss(f):
    parts = []
    if f.get("kev"):
        parts.append("KEV")
    if f.get("epss") is not None:
        parts.append(f"EPSS {f['epss']:.3f}")
    return " · ".join(parts) or "-"


def _table(rows):
    lines = ["| 우선순위 | 분류 | 대상 | 설치 | 수정/목표 | advisory | KEV·EPSS | 위치 | ID |",
             "|---|---|---|---|---|---|---|---|---|"]
    for f in rows:
        lines.append("| {p} | {c} | {e} {n} | {i} | {x} | {a} | {k} | {l} | {id} |".format(
            p=f["priority"], c=CAT_KO[f["category"]], e=esc(f["ecosystem"]), n=code(f["package"], 80),
            i=esc(", ".join(f["installed"]) or "?", 60), x=esc(f["fixed"] or "-", 40),
            a=esc(", ".join([f["advisory"]] + [a for a in f["advisories"] if a != f["advisory"]][:2]), 80),
            k=_kev_epss(f), l=esc(", ".join(f["locations"]), 80), id=f["id"]))
    return lines


def render_md(report) -> str:
    h = report["header"]
    inp = h["input"]
    osv = inp["online_osv"]
    feeds = inp["feeds"]
    L = ["# security-checker 점검 보고서", ""]
    L.append(f"- 생성: {h['generated_at']} · 기준일: {h['evaluated_on']} · 직전 실행: {h.get('previous_run') or '없음'}")
    feed_txt = (f"{esc(feeds[-1]['label'])} 포함 {len(feeds)}개(최근 {inp['cache_days']}일)" if feeds else "없음")
    L.append(f"- 입력: {'서명 검증됨' if inp['verification'] == 'verified' else '**검증 안 된 개발용 입력**'} · 피드 {feed_txt}"
             f" · advisory {inp['advisories']}건 · 런타임 표 {esc(inp.get('runtimes_as_of') or '없음')}")
    proj = report["scope"]["projects"]
    L.append(f"- 범위: machine {'포함' if report['scope']['machine'] else '제외'} · project {len(proj)}개"
             + (f"({', '.join(esc(p, 60) for p in proj)})" if proj else ""))
    if osv["enabled"]:
        L.append(f"- 온라인 OSV: 켜짐 — api.osv.dev에 패키지명·버전 {osv['packages_sent']}건 전송(경로·호스트명·프로젝트명 제외)"
                 + (f", 오류: {esc(osv['error'])}" if osv.get("error") else ""))
    else:
        L.append("- 온라인 OSV: 꺼짐(외부 전송 없음)")
    L += ["", "이 보고서는 제안만 담습니다. 아무것도 적용하지 않았습니다. 명령은 검토 후 사람이 실행합니다.", ""]

    # 1. 요약
    s = report["summary"]
    L += ["## 요약", "", "| 범위 | " + " | ".join(PRIORITIES) + " | 합계 |", "|---|" + "---:|" * (len(PRIORITIES) + 1)]
    for scope in ("machine", "project", "total"):
        row = s[scope]
        label = {"machine": "machine", "project": "project", "total": "합계"}[scope]
        L.append(f"| {label} | " + " | ".join(str(row[p]) for p in PRIORITIES) + f" | {sum(row.values())} |")
    L.append("")

    # 2. 변경 사항
    ch = report["changes"]
    L += ["## 변경 사항", ""]
    if not ch["compared"]:
        L += ["직전 실행 기록이 없어 비교하지 않았습니다(첫 실행).", ""]
    else:
        c = ch["counts"]
        L.append(f"새로 생김 {c['new']} · 해결됨 {c['resolved']} · 바뀜 {c['changed']} · 그대로 {c['unchanged']}")
        L.append("")
        groups = {}
        for e in ch["entries"]:
            key = (e["change"], e["ecosystem"], e["package"], e["advisory"], tuple(x["text"] for x in e["causes"]))
            groups.setdefault(key, []).append(e)
        if not groups:
            L.append("변경 없음.")
        for (change, eco, pkg, adv, causes), es in groups.items():
            where = ", ".join(sorted(_where(e["scope"], e["project"]) for e in es))
            L.append(f"- [{CHANGE_KO[change]}] {esc(eco)} {code(pkg, 80)} {esc(adv, 60)} — 위치: {where}"
                     f" — 원인: {esc('; '.join(causes), 200)}")
        L.append("")

    # 3. Machine
    fm = [f for f in report["findings"] if f["scope"] == "machine"]
    L += ["## Machine", ""]
    if not report["scope"]["machine"]:
        L += ["점검하지 않음(--no-machine).", ""]
    elif not fm:
        L += ["해당 항목 없음.", ""]
    else:
        L += _table(fm) + [""]

    # 4. Project
    L += ["## Project", ""]
    if not proj:
        L += ["점검한 프로젝트 없음.", ""]
    for p in proj:
        rows = [f for f in report["findings"] if f["scope"] == "project" and f["project"] == p]
        L += [f"### {esc(p, 80)}", ""]
        L += (_table(rows) if rows else ["해당 항목 없음."]) + [""]

    # 5. 조치 제안
    L += ["## 조치 제안", ""]
    if not report["actions"]:
        L += ["제안할 조치 없음.", ""]
    for n, a in enumerate(report["actions"], 1):
        L.append(f"{n}. **[{a['priority']}] {esc(a['ecosystem'])} {code(a['package'], 80)}** "
                 f"({', '.join(CAT_KO[c] for c in a['categories'])}) — 위치: {esc('; '.join(a['where']), 300)}")
        for st in a["steps"]:
            w = st["where"] if st["where"] == "machine" else "project:" + esc(st["where"].split(":", 1)[1], 80)
            if st["kind"] == "command":
                L.append(f"   - 제안 명령({w}): {code(st['text'], 300)}")
            elif st["kind"] == "sentence":
                L.append(f"   - 제안({w}): {esc_sentence(st['text'])}")
            else:
                body = _CTRL.sub(lambda m: "\n" if m.group(0) == "\n" else " ", st["text"]).replace("```", "'''")
                L += [f"   - 제안 diff({w}):", "", "```diff", body.rstrip("\n"), "```"]
            if st.get("note"):
                L.append(f"     - 안내: {esc(st['note'], 300)}")
    L.append("")

    # 6. 점검하지 못한 것
    L += ["## 점검하지 못한 것", ""]
    un = report["unchecked"]
    q = report["quarantined"]
    if not un and not q:
        L += ["없음.", ""]
    else:
        L += ["| 범위 | 대상 | 이유 |", "|---|---|---|"]
        for u in un:
            L.append(f"| {_where(u.get('scope', 'machine'), u.get('project'))} | {esc(u['what'], 80)} | {esc(u['reason'], 160)} |")
        if q:
            L.append(f"| feed | 격리된 항목 {len(q)}건 | 피드 명령이 로컬 템플릿과 달라 평가하지 않음(변조 가능성): {esc(', '.join(q[:10]), 200)} |")
        L.append("")
    return "\n".join(L)
