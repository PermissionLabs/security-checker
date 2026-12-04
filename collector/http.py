"""HTTP fetching with timeouts, per-host rate limiting, size caps and an
on-disk cache for raw responses (cache/ is gitignored; nothing in it is ever
executed). Stdlib only."""
from __future__ import annotations

import hashlib
import json
import os
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

USER_AGENT = "security-checker-feed/0.1 (+https://github.com/PermissionLabs/security-checker)"
DEFAULT_TIMEOUT = 20
MAX_BYTES = 25 * 1024 * 1024

# Minimum seconds between requests to the same host.
HOST_INTERVAL = {
    "api.github.com": 1.0,
    "api.osv.dev": 0.25,
    "services.nvd.nist.gov": 6.5,  # 5 requests / 30 s without a key
    "hn.algolia.com": 1.0,
    "news.hada.io": 2.0,
    "cveawg.mitre.org": 0.5,
}
DEFAULT_INTERVAL = 0.5
ALLOWED_SCHEMES = {"https"}


class FetchError(Exception):
    def __init__(self, msg, status=None):
        super().__init__(msg)
        self.status = status


@dataclass
class Response:
    url: str
    status: int
    headers: dict
    body: bytes

    def json(self):
        return json.loads(self.body.decode("utf-8"))

    def text(self):
        return self.body.decode("utf-8", errors="replace")


@dataclass
class Fetcher:
    cache_dir: str | None = None
    timeout: int = DEFAULT_TIMEOUT
    github_token: str | None = None  # optional, CI only; never logged
    reuse_cache: bool = False  # dev: answer from cache/raw/<date>/ when present (no request)
    _last: dict = field(default_factory=dict)
    request_count: dict = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def _wait(self, host):
        # Thread-safe: each caller reserves the next free slot for the host,
        # so a thread pool still keeps the per-host minimum interval.
        interval = HOST_INTERVAL.get(host, DEFAULT_INTERVAL)
        with self._lock:
            now = time.monotonic()
            last = self._last.get(host)
            slot = now if last is None else max(now, last + interval)
            self._last[host] = slot
        if slot > now:
            time.sleep(slot - now)

    def _cache_path(self, url, method, data):
        if not self.cache_dir:
            return None
        h = hashlib.sha256((method + " " + url + " " + (data or b"").decode("utf-8", "replace")).encode()).hexdigest()[:24]
        host = urllib.parse.urlsplit(url).hostname or "unknown"
        d = os.path.join(self.cache_dir, host)
        os.makedirs(d, exist_ok=True)
        return os.path.join(d, h)

    def fetch(self, url, *, method="GET", data=None, headers=None, expect=None,
              range_bytes=None, max_bytes=MAX_BYTES, tag=None) -> Response:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ALLOWED_SCHEMES:
            raise FetchError(f"refusing non-https url scheme {parts.scheme!r}")
        host = parts.hostname or ""
        key = tag or host
        cp = self._cache_path(url, method, data)
        if self.reuse_cache and cp and os.path.exists(cp) and os.path.exists(cp + ".meta.json"):
            with open(cp + ".meta.json") as f:
                meta = json.load(f)
            with open(cp, "rb") as f:
                return Response(url, meta.get("status", 200), meta.get("headers", {}), f.read())
        self._wait(host)
        with self._lock:
            self.request_count[key] = self.request_count.get(key, 0) + 1
        hdrs = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
        if host == "api.github.com":
            hdrs["Accept"] = "application/vnd.github+json"
            hdrs["X-GitHub-Api-Version"] = "2022-11-28"
            if self.github_token:
                hdrs["Authorization"] = f"Bearer {self.github_token}"
        if range_bytes:
            hdrs["Range"] = f"bytes=0-{int(range_bytes) - 1}"
        hdrs.update(headers or {})
        req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
        ctx = ssl.create_default_context()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as r:
                body = r.read(max_bytes + 1)
                if len(body) > max_bytes:
                    raise FetchError(f"response larger than {max_bytes} bytes")
                resp = Response(r.geturl(), r.status, {k.lower(): v for k, v in r.headers.items()}, body)
        except urllib.error.HTTPError as e:
            raise FetchError(f"HTTP {e.code}", status=e.code) from None
        except urllib.error.URLError as e:
            raise FetchError(f"network error: {type(e.reason).__name__}") from None
        except (TimeoutError, OSError) as e:
            raise FetchError(f"network error: {type(e).__name__}") from None
        final_scheme = urllib.parse.urlsplit(resp.url).scheme
        if final_scheme not in ALLOWED_SCHEMES:
            raise FetchError("redirected to non-https url")
        ctype = resp.headers.get("content-type", "")
        if expect == "json" and "json" not in ctype and not resp.body.lstrip().startswith((b"{", b"[")):
            raise FetchError(f"expected JSON, got {ctype or 'unknown content-type'}", status=resp.status)
        if expect == "xml" and not any(x in ctype for x in ("xml", "rss", "atom")) \
                and not resp.body.lstrip().startswith(b"<?xml"):
            raise FetchError(f"expected XML feed, got {ctype or 'unknown content-type'}", status=resp.status)
        if cp:
            with open(cp, "wb") as f:
                f.write(resp.body)
            keep = {k: v for k, v in resp.headers.items() if k in ("content-type", "link", "etag", "last-modified")}
            with open(cp + ".meta.json", "w") as f:
                json.dump({"url": url, "status": resp.status, "headers": keep, "fetched_at": time.time()}, f)
        return resp
