"""Build release assets for a feed date: advisories.json (for the skill),
release-notes.md (for people) and SHA256SUMS. Publishing the tag/release is
done by a person; see README "Release"."""
from __future__ import annotations

import hashlib
import json
import os

from checklib import templates
from checklib.jsonschema_lite import validate

from .run import NOTICE, load_schema

REPO = "permissionlabs/security-checker"
TYPE_KO = {"vulnerability": "취약점", "malware": "악성 패키지", "vendor_update": "벤더 업데이트", "incident": "사고"}
MAX_PER_GROUP = 150  # keeps the release body under GitHub's size limit
PRI_KO = {"urgent": "긴급", "high": "높음", "normal": "보통"}


def tag_for(feed_date: str) -> str:
    return "v" + feed_date.replace("-", ".")


def _fix_lines(item):
    out = []
    for f in item["fix"]:
        if f["argv"]:
            out.append(("제안", f"`{templates.display(f['argv'])}`"))
        note = templates.FIX_NOTES.get(f.get("note_id") or "")
        if note:
            out.append(("안내", note))
    return out


def render_notes(feed, actionable, tag) -> str:
    rt = (feed.get("runtimes") or {}).get("products") or {}
    lines = [f"# security-checker {tag}", "",
             f"피드 날짜: {feed['feed_date']} · 생성: {feed['generated_at']} · 조치 대상 {len(actionable)}건 "
             f"(전체 {len(feed['items'])}건, 발견 신호 {len(feed['signals'])}건, 런타임 표 {len(rt)}개 제품)", "",
             "`advisories.json`에는 그날의 전체 항목과 런타임 지원 표(`runtimes`)가 들어 있습니다. "
             "아래에는 조치 대상만 적었습니다.", "",
             "이 노트는 사람이 읽는 요약입니다. 스킬은 `advisories.json`만 읽고, 서명을 검증한 뒤 로컬에서 점검합니다.", ""]
    for pri in ("urgent", "high"):
        group = [i for i in actionable if i["priority"] == pri]
        if not group:
            continue
        lines += [f"## {PRI_KO[pri]} ({len(group)})", ""]
        for t in ("malware", "vendor_update", "vulnerability", "incident"):
            sub = [i for i in group if i["type"] == t]
            if not sub:
                continue
            lines += [f"### {TYPE_KO[t]} ({len(sub)})", ""]
            if len(sub) > MAX_PER_GROUP:
                lines += [f"상위 {MAX_PER_GROUP}건만 적었습니다. 나머지 {len(sub) - MAX_PER_GROUP}건은 `advisories.json`에 있습니다.", ""]
            for i in sub[:MAX_PER_GROUP]:
                aff = ", ".join(f"{a['ecosystem']}:{a['product']} {a.get('range_raw', '')}".strip()
                                for a in i["affected"][:3])
                link = i["links"].get("ghsa") or i["links"].get("osv") or i["links"].get("cve") or \
                    (i["links"]["vendor"][0] if i["links"]["vendor"] else "")
                lines.append(f"- **{i['id']}** {i['title']} — {i['priority_reason']}")
                if aff:
                    lines.append(f"  - 대상: {aff}")
                for label, text in _fix_lines(i)[:2]:
                    lines.append(f"  - {label}: {text}")
                if link:
                    lines.append(f"  - 출처: {link}")
            lines.append("")
    lines += ["## 소스 상태", "", "| 소스 | 상태 | 항목 |", "|---|---|---|"]
    for s in feed["source_status"]:
        lines.append(f"| {s['source_id']} | {s['status']} | {s['items']} |")
    lines += ["", "## 검증", "", "```sh",
              f"gh release verify {tag} -R {REPO}",
              f"gh release verify-asset {tag} advisories.json -R {REPO}",
              f"gh attestation verify advisories.json -R {REPO} \\",
              f"  --signer-workflow {REPO}/.github/workflows/release-prep.yml",
              "```", "", "## 출처 표시", "", NOTICE, ""]
    return "\n".join(lines)


def build(feed_path, out_root) -> tuple[int, str | None]:
    with open(feed_path, encoding="utf-8") as f:
        feed = json.load(f)
    schema = load_schema()
    errs = validate(feed, schema)
    if errs:
        raise SystemExit("feed invalid: " + "; ".join(errs[:10]))
    actionable = [i for i in feed["items"] if i["actionable"]]
    if not actionable:
        return 0, None
    tag = tag_for(feed["feed_date"])
    # advisories.json carries ALL items of the day (not only actionable ones):
    # the skill accumulates verified releases and matches whole dependency
    # trees, so normal-priority vulnerabilities and withdrawals matter too.
    adv = {"schema_version": feed["schema_version"], "kind": "advisories", "repo": REPO, "tag": tag,
           "feed_date": feed["feed_date"], "generated_at": feed["generated_at"], "items": feed["items"],
           "reference": feed["reference"], "notice": NOTICE}
    if feed.get("runtimes"):
        adv["runtimes"] = feed["runtimes"]
    errs = validate(adv, schema["$defs"]["advisories"], root=schema)
    if errs:
        raise SystemExit("advisories invalid: " + "; ".join(errs[:10]))
    out = os.path.join(out_root, tag)
    os.makedirs(out, exist_ok=True)
    files = {
        "advisories.json": json.dumps(adv, ensure_ascii=False, indent=1) + "\n",
        "release-notes.md": render_notes(feed, actionable, tag),
    }
    sums = []
    for name, content in files.items():
        data = content.encode("utf-8")
        with open(os.path.join(out, name), "wb") as f:
            f.write(data)
        sums.append(f"{hashlib.sha256(data).hexdigest()}  {name}")
    with open(os.path.join(out, "SHA256SUMS"), "w") as f:
        f.write("\n".join(sums) + "\n")
    return len(actionable), out
