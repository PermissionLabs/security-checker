"""Discovery signals: title + link only. Signals never produce check/fix
commands; they are linked to an item only when they mention an ID that a
primary/secondary structured source already published."""
from __future__ import annotations

import json
import os
import re
import time
import urllib.parse
from datetime import timedelta

from ..http import FetchError
from ..model import clean_text, extract_ids, https_url, iso, parse_feed
from . import SourceResult

GEEKNEWS = "https://news.hada.io/rss/news"
GEEKNEWS_MIN_INTERVAL = 6 * 3600  # at most ~4 fetches a day
HN_SEARCH = "https://hn.algolia.com/api/v1/search_by_date"
HN_QUERIES = ["CVE", "vulnerability", "malicious package", "supply chain attack"]
HN_MIN_POINTS = 20
KISA = "https://www.boho.or.kr/kr/rss.do?bbsId=B0000133"
BLOGS = {
    "blog_socket": "https://socket.dev/api/blog/feed.atom",
    "blog_stepsecurity": "https://www.stepsecurity.io/blog/rss.xml",
    "blog_aikido": "https://www.aikido.dev/blog/rss.xml",
    "blog_snyk": "https://snyk.io/blog/feed/",
}
SECURITY_KW = re.compile(
    r"CVE-|GHSA-|MAL-|취약점|보안 ?패치|보안 ?업데이트|악성 ?패키지|공급망|제로데이|zero[- ]day|0-day|"
    r"malicious|malware|vulnerab|backdoor|exploit|compromis|supply[- ]chain|worm|hijack|RCE\b",
    re.IGNORECASE,
)
SIGNAL_WINDOW = timedelta(days=2)


def _signal(source_id, title, url, published, discussion=None):
    title = clean_text(title, 300)
    matched = sorted({m.group(0).lower().strip() for m in SECURITY_KW.finditer(title)})[:10]
    sig = {"source_id": source_id, "title": title, "url": url, "published_at": iso(published),
           "matched": [m[:40] for m in matched], "mentioned_ids": extract_ids(title), "confidence": "unconfirmed",
           "reuse": "link"}
    if discussion:
        sig["discussion_url"] = discussion
    return sig


def _feed_signals(fetcher, source_id, url, now, keyword_filter=True, headers=None):
    res = SourceResult(source_id)
    try:
        r = fetcher.fetch(url, expect="xml", tag=source_id, headers=headers)
        entries = parse_feed(r.body)
    except FetchError as e:
        if e.status == 304:
            res.status, res.note, res.http_status = "empty", "not modified", 304
        else:
            res.status, res.error, res.http_status = "error", str(e), e.status
        return res, None
    except ValueError as e:
        res.status, res.error = "error", f"parse error: {e}"[:300]
        return res, None
    for e in entries:
        link = https_url(e["link"])
        if not link or not e["published"] or e["published"] < now - SIGNAL_WINDOW:
            continue
        if keyword_filter and not SECURITY_KW.search(e["title"] or ""):
            continue
        res.signals.append(_signal(source_id, e["title"], link, e["published"]))
    if not res.signals:
        res.status = "empty"
    return res, r


def collect_geeknews(fetcher, now, state_dir) -> SourceResult:
    state_path = os.path.join(state_dir, "geeknews.json") if state_dir else None
    state = {}
    if state_path and os.path.exists(state_path):
        try:
            with open(state_path) as f:
                state = json.load(f)
        except (OSError, json.JSONDecodeError):
            state = {}
    if time.time() - state.get("last_fetch", 0) < GEEKNEWS_MIN_INTERVAL:
        res = SourceResult("geeknews", status="skipped")
        res.note = "fetched less than 6h ago (rate policy: 1-4 fetches/day)"
        return res
    headers = {}
    if state.get("etag"):
        headers["If-None-Match"] = state["etag"]
    if state.get("last_modified"):
        headers["If-Modified-Since"] = state["last_modified"]
    res, resp = _feed_signals(fetcher, "geeknews", GEEKNEWS, now, headers=headers)
    if state_path and res.status != "error":
        new_state = {"last_fetch": time.time()}
        if resp is not None:
            if resp.headers.get("etag"):
                new_state["etag"] = resp.headers["etag"]
            if resp.headers.get("last-modified"):
                new_state["last_modified"] = resp.headers["last-modified"]
        os.makedirs(state_dir, exist_ok=True)
        with open(state_path, "w") as f:
            json.dump(new_state, f)
    return res


def collect_hn(fetcher, window_start, now) -> SourceResult:
    res = SourceResult("hn_algolia")
    seen, errors = set(), []
    since = int(min(window_start, now - SIGNAL_WINDOW).timestamp())
    for q in HN_QUERIES:
        params = urllib.parse.urlencode({
            "query": q, "tags": "story", "restrictSearchableAttributes": "title", "typoTolerance": "false",
            "numericFilters": f"created_at_i>{since},points>={HN_MIN_POINTS}", "hitsPerPage": "30",
        })
        try:
            data = fetcher.fetch(f"{HN_SEARCH}?{params}", expect="json", tag="hn_algolia").json()
        except FetchError as e:
            errors.append(str(e))
            continue
        for hit in data.get("hits", []):
            oid = str(hit.get("objectID") or "")
            if not oid.isdigit() or oid in seen:
                continue
            seen.add(oid)
            discussion = f"https://news.ycombinator.com/item?id={oid}"
            url = https_url(hit.get("url")) or discussion
            from ..model import parse_dt
            res.signals.append(_signal("hn_algolia", hit.get("title") or "", url,
                                       parse_dt(hit.get("created_at")), discussion))
    if errors:
        res.status, res.error = ("partial" if res.signals else "error"), "; ".join(errors)[:300]
    elif not res.signals:
        res.status = "empty"
    return res


def collect_kisa(fetcher, now) -> SourceResult:
    res, _ = _feed_signals(fetcher, "kisa_boho", KISA, now, keyword_filter=False)
    for s in res.signals:
        s["matched"] = ["kisa-notice"]
    return res


def collect_blogs(fetcher, now) -> list[SourceResult]:
    return [_feed_signals(fetcher, sid, url, now)[0] for sid, url in BLOGS.items()]
