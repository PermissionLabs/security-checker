"""Build release assets for a feed date: advisories.json (for the skill),
release-notes.md (for people) and SHA256SUMS. A release is cut every day that
has at least one item; release-prep.yml attests and publishes it."""
from __future__ import annotations

import hashlib
import json
import os
import re

from checklib import templates
from checklib.jsonschema_lite import validate

from .run import NOTICE, load_schema

REPO = "PermissionLabs/security-checker"
TYPE_EN = {"vulnerability": "Vulnerabilities", "malware": "Malicious packages", "vendor_update": "Vendor updates", "incident": "Incidents"}
MAX_PER_GROUP = 150  # keeps the release body under GitHub's size limit
PRI_EN = {"urgent": "Urgent", "high": "High", "normal": "Normal"}


# vYYYY.MM.DD, or vYYYY.MM.DD.N (N = 1..99) for a same-day re-release when the
# first tag was published but GitHub never created its release attestation.
TAG_RE = re.compile(r"^v\d{4}\.\d{2}\.\d{2}(\.[1-9]\d?)?$")


def tag_for(feed_date: str) -> str:
    return "v" + feed_date.replace("-", ".")


def check_tag(tag: str, feed_date: str) -> str:
    """Validate a release tag override against the feed date."""
    if not TAG_RE.fullmatch(tag or ""):
        raise SystemExit(f"invalid tag {tag!r}: expected vYYYY.MM.DD or vYYYY.MM.DD.N")
    if tag[:11] != tag_for(feed_date):
        raise SystemExit(f"tag {tag} does not match feed date {feed_date}")
    return tag


def _fix_lines(item):
    out = []
    for f in item["fix"]:
        if f["argv"]:
            out.append(("Fix", f"`{templates.display(f['argv'])}`"))
        note = templates.FIX_NOTES.get(f.get("note_id") or "")
        if note:
            out.append(("Note", note))
    return out


def render_notes(feed, actionable, tag) -> str:
    rt = (feed.get("runtimes") or {}).get("products") or {}
    lines = [f"# security-checker {tag}", "",
             f"Feed date {feed['feed_date']} · generated {feed['generated_at']} · "
             f"**{len(actionable)} actionable** of {len(feed['items'])} items · "
             f"{len(feed['signals'])} signals · runtime table: {len(rt)} products", "",
             "`advisories.json` holds every item of the day plus the runtime support table. "
             "The skill reads only that file, after verifying the release.", ""]
    if not actionable:
        lines += ["## No action needed today", "",
                  "Nothing urgent or high-priority with a local check. "
                  "Lower-priority items are still in `advisories.json` for dependency matching.", ""]
    for pri in ("urgent", "high"):
        group = [i for i in actionable if i["priority"] == pri]
        if not group:
            continue
        lines += [f"## {PRI_EN[pri]} ({len(group)})", ""]
        for t in ("malware", "vendor_update", "vulnerability", "incident"):
            sub = [i for i in group if i["type"] == t]
            if not sub:
                continue
            lines += [f"### {TYPE_EN[t]} ({len(sub)})", ""]
            if len(sub) > MAX_PER_GROUP:
                lines += [f"First {MAX_PER_GROUP} shown; {len(sub) - MAX_PER_GROUP} more in `advisories.json`.", ""]
            for i in sub[:MAX_PER_GROUP]:
                aff = ", ".join(f"{a['ecosystem']}:{a['product']} {a.get('range_raw', '')}".strip()
                                for a in i["affected"][:3])
                link = i["links"].get("ghsa") or i["links"].get("osv") or i["links"].get("cve") or \
                    (i["links"]["vendor"][0] if i["links"]["vendor"] else "")
                lines.append(f"- **{i['id']}** {i['title']} — {i['priority_reason']}")
                if aff:
                    lines.append(f"  - Affected: {aff}")
                for label, text in _fix_lines(i)[:2]:
                    lines.append(f"  - {label}: {text}")
                if link:
                    lines.append(f"  - Source: {link}")
            lines.append("")
    lines += ["## Sources", "", "| source | status | items |", "|---|---|---|"]
    for s in feed["source_status"]:
        lines.append(f"| {s['source_id']} | {s['status']} | {s['items']} |")
    lines += ["", "## Verify", "", "```sh",
              f"gh api repos/{REPO}/releases/tags/{tag} --jq '.immutable, (.assets[] | .name + \" \" + .digest)'",
              "shasum -a 256 -c SHA256SUMS",
              f"gh attestation verify advisories.json -R {REPO} \\",
              f"  --signer-workflow {REPO}/.github/workflows/release-prep.yml",
              "```", "", "## Attribution", "", NOTICE, ""]
    return "\n".join(lines)


def build(feed_path, out_root, tag=None) -> tuple[int, str | None]:
    with open(feed_path, encoding="utf-8") as f:
        feed = json.load(f)
    schema = load_schema()
    errs = validate(feed, schema)
    if errs:
        raise SystemExit("feed invalid: " + "; ".join(errs[:10]))
    actionable = [i for i in feed["items"] if i["actionable"]]
    if not feed["items"]:
        return 0, None  # released daily, but never an empty release
    tag = check_tag(tag, feed["feed_date"]) if tag else tag_for(feed["feed_date"])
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
