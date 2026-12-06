"""Daily collection: fetch sources, normalize, merge, prioritize, validate and
write feed/YYYY-MM-DD.json."""
from __future__ import annotations

import glob
import json
import os
from datetime import date, datetime, timedelta, timezone

from checklib.jsonschema_lite import validate

from . import REPO_ROOT, __version__
from .http import Fetcher
from .manual import collect_manual
from .model import SOURCES, compute_priority, iso, merge_items, utcnow
from .sources import news, runtimes, structured, vendor

NOTICE = (
    "Data attribution: GitHub Advisory Database (CC BY 4.0, titles reused, summaries rewritten by this project); "
    "CISA KEV (CC0); OSV.dev records under each source's license (OpenSSF malicious-packages Apache-2.0, "
    "RustSec CC0, Go/PyPA CC BY 4.0); CVE records per CVE Terms of Use; See EPSS at https://www.first.org/epss. "
    "Runtime release lines: endoflife.date (MIT). "
    "News and community entries are title + link only. No warranty of completeness or accuracy. See NOTICE.md."
)
PRIORITY_ORDER = {"urgent": 0, "high": 1, "normal": 2}
ALL_SOURCES = ["ghsa", "ghsa_repo", "osv", "cisa_kev", "chrome", "apple_gdmf", "nodejs", "endoflife_date", "cvelist",
               "nvd", "epss", "geeknews", "hn_algolia", "kisa_boho", "blogs", "manual_inputs"]
SCHEMA_VERSION = "1.1"
MAX_CATCHUP_DAYS = 7


def load_schema():
    with open(os.path.join(REPO_ROOT, "schema", "feed.schema.json"), encoding="utf-8") as f:
        return json.load(f)


def _previous_index(feed_dir, feed_date: date, days=7):
    idx = {}
    for d in range(days, 0, -1):
        p = os.path.join(feed_dir, f"{(feed_date - timedelta(days=d)).isoformat()}.json")
        if not os.path.exists(p):
            continue
        try:
            with open(p, encoding="utf-8") as f:
                prev = json.load(f)
        except (OSError, json.JSONDecodeError):
            continue
        for it in prev.get("items", []):
            rec = (it.get("modified_at"), it.get("first_seen_at"), it.get("status"))
            for k in [it["id"]] + it.get("aliases", []):
                idx[k] = rec
    return idx


def _window_start(feed_dir, feed_date: date, end: datetime, window_hours: int) -> datetime:
    """Start the window where the latest earlier feed's window ended, when that is
    earlier than the default, so a skipped day leaves no gap. Never reach back more
    than MAX_CATCHUP_DAYS."""
    start = end - timedelta(hours=window_hours)
    for d in range(1, MAX_CATCHUP_DAYS + 1):
        p = os.path.join(feed_dir, f"{(feed_date - timedelta(days=d)).isoformat()}.json")
        if not os.path.exists(p):
            continue
        try:
            with open(p, encoding="utf-8") as f:
                prev_end = datetime.fromisoformat(json.load(f)["window"]["end"].replace("Z", "+00:00"))
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            continue
        if prev_end < start:
            start = max(prev_end, end - timedelta(days=MAX_CATCHUP_DAYS))
        break
    return start


def _apply_history(items, prev_idx):
    out = []
    for it in items:
        rec = next((prev_idx[k] for k in [it["id"]] + it["aliases"] if k in prev_idx), None)
        if rec:
            modified, first_seen, prev_status = rec
            if modified == it["modified_at"] and prev_status == it["status"]:
                continue  # already published unchanged
            it["first_seen_at"] = first_seen or it["first_seen_at"]
            if it["status"] == "new":
                it["status"] = "updated"
        out.append(it)
    return out


def _link_signals(items, signals):
    by_id = {}
    for it in items:
        for k in [it["id"]] + it["aliases"]:
            by_id[k] = it
    for s in signals:
        for mid in s["mentioned_ids"]:
            it = by_id.get(mid)
            if it:
                s["confidence"] = "confirmed"
                for u in (s["url"], s.get("discussion_url")):
                    if u and u not in it["links"]["discovery"]:
                        it["links"]["discovery"].append(u)


def _status_entry(res, fetcher, now, tag_map):
    meta = SOURCES[res.source_id]
    entry = {
        "source_id": res.source_id, "name": meta["name"], "status": res.status, "tier": meta["tier"],
        "license": meta["license"], "reuse": meta["reuse"],
        "requests": sum(fetcher.request_count.get(t, 0) for t in tag_map.get(res.source_id, [res.source_id])),
        "items": len(res.items) + len(res.signals), "http_status": res.http_status, "fetched_at": iso(now),
    }
    if res.truncated:
        entry["truncated"] = True
    if res.note:
        entry["note"] = res.note[:300]
    if res.error:
        entry["error"] = res.error[:300]
    return entry


def collect(feed_date: date, *, feed_dir, cache_dir, window_hours=36, sources=None, with_nvd=False,
            github_token=None, manual_path=None, now=None, reuse_cache=False) -> dict:
    now = now or utcnow()
    end = min(now, datetime.combine(feed_date + timedelta(days=1), datetime.min.time(), tzinfo=timezone.utc))
    start = _window_start(feed_dir, feed_date, end, window_hours)
    want = set(sources or ALL_SOURCES)
    fetcher = Fetcher(cache_dir=os.path.join(cache_dir, "raw", feed_date.isoformat()) if cache_dir else None,
                      github_token=github_token, reuse_cache=reuse_cache)
    results, items, signals, reference = [], [], [], {}

    def add(res):
        results.append(res)
        items.extend(res.items)
        signals.extend(res.signals)
        reference.update(res.reference)

    if "ghsa" in want:
        add(structured.collect_ghsa(fetcher, start, now))
    if "ghsa_repo" in want:
        add(structured.collect_ghsa_repos(fetcher, start, now))
    if "osv" in want:
        add(structured.collect_osv(fetcher, start, now))
    kev_res = None
    if "cisa_kev" in want:
        kev_res = structured.collect_kev(fetcher, start, now)
        add(kev_res)
    if "chrome" in want:
        for r in vendor.collect_chrome(fetcher, start, now):
            add(r)
    if "apple_gdmf" in want:
        add(vendor.collect_apple_gdmf(fetcher, start, now))
    if "nodejs" in want:
        for r in vendor.collect_node(fetcher, start, now):
            add(r)
    runtime_table = None
    if "endoflife_date" in want:
        rt_res = runtimes.collect_runtimes(fetcher, now)
        results.append(rt_res)
        runtime_table = rt_res.extra.get("runtimes")

    merged = merge_items(items)
    if kev_res and "kev_map" in kev_res.extra:
        structured.apply_kev(merged, kev_res.extra["kev_map"])
    if "cvelist" in want:
        results.append(structured.collect_cvelist(fetcher, merged, now))
    if "nvd" in want:
        results.append(structured.collect_nvd(fetcher, merged, now, enabled=with_nvd))
    if "epss" in want:
        results.append(structured.collect_epss(fetcher, merged, now))
    else:
        for it in merged:
            it.pop("extra_epss", None)
    for it in merged:
        compute_priority(it)

    state_dir = os.path.join(cache_dir, "state") if cache_dir else None
    if "geeknews" in want:
        add(news.collect_geeknews(fetcher, now, state_dir))
    if "hn_algolia" in want:
        add(news.collect_hn(fetcher, start, now))
    if "kisa_boho" in want:
        add(news.collect_kisa(fetcher, now))
    if "blogs" in want:
        for r in news.collect_blogs(fetcher, now):
            add(r)
    if "manual_inputs" in want:
        add(collect_manual(fetcher, manual_path or os.path.join(REPO_ROOT, "inputs", "manual.yaml"), now))

    merged = _apply_history(merged, _previous_index(feed_dir, feed_date))
    _link_signals(merged, signals)
    merged.sort(key=lambda it: (PRIORITY_ORDER[it["priority"]], it["id"]))
    signals.sort(key=lambda s: (s["published_at"] or "", s["url"]), reverse=True)
    # de-duplicate signals by URL
    seen, uniq = set(), []
    for s in signals:
        if s["url"] not in seen:
            seen.add(s["url"])
            uniq.append(s)

    tag_map = {"chrome_releases": ["chrome_releases"], "nodejs_dist": ["nodejs_dist"]}
    feed = {
        "schema_version": SCHEMA_VERSION,
        "feed_date": feed_date.isoformat(),
        "generated_at": iso(now),
        "generator": {"name": "security-checker", "version": __version__},
        "window": {"start": iso(start), "end": iso(end)},
        "source_status": [_status_entry(r, fetcher, now, tag_map) for r in results],
        "items": merged,
        "signals": uniq,
        "reference": reference,
        "notice": NOTICE,
    }
    if runtime_table:
        feed["runtimes"] = runtime_table
    return feed


def write_feed(feed, feed_dir) -> str:
    errors = validate(feed, load_schema())
    if errors:
        raise SystemExit("feed failed schema validation:\n  " + "\n  ".join(errors[:30]))
    os.makedirs(feed_dir, exist_ok=True)
    path = os.path.join(feed_dir, f"{feed['feed_date']}.json")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(feed, f, ensure_ascii=False, indent=1, sort_keys=False)
        f.write("\n")
    os.replace(tmp, path)
    return path


def summarize(feed) -> str:
    items = feed["items"]
    by_pri = {p: sum(1 for i in items if i["priority"] == p) for p in PRIORITY_ORDER}
    by_type = {}
    for i in items:
        by_type[i["type"]] = by_type.get(i["type"], 0) + 1
    lines = [f"feed {feed['feed_date']}: {len(items)} items, actionable {sum(i['actionable'] for i in items)}, "
             f"signals {len(feed['signals'])}, runtime products {len((feed.get('runtimes') or {}).get('products', {}))}",
             f"  priority: {by_pri}", f"  type: {by_type}", "  sources:"]
    for s in feed["source_status"]:
        lines.append(f"    {s['source_id']:<22} {s['status']:<8} req={s['requests']:<3} n={s['items']:<4} "
                     + (s.get("error") or s.get("note") or ""))
    return "\n".join(lines)


def existing_feeds(feed_dir):
    return sorted(glob.glob(os.path.join(feed_dir, "????-??-??.json")))
