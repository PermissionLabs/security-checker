# Discovering items on X (Twitter)

The collector does not scrape X: the API is costly, the terms are restrictive, and mirrors break often.
Instead, each daily collection has two steps:

1. **Read.** An agent with browser access reads the maintainer's own X home timeline in the maintainer's logged-in browser, read-only (no likes, reposts, follows or other clicks), up to 50 posts. It keeps security posts from the last 48 hours and records only the post URL, any CVE, GHSA or OSV IDs, the product names and a one-line topic in its own words. The result goes to a local file outside this repo.
2. **Confirm.** The collection agent reads that file, confirms each ID in a primary source (vendor advisory, GHSA, CVE record, OSV entry), or finds the ID from the topic when the post had none, and adds only `url`, `ids` and `added` to `inputs/manual.yaml`. Posts with no confirmed ID are dropped.

The collector then adds a link to the feed only after it confirms every ID in a primary source (CVE Services, GHSA, OSV).
Post text, opinions and images are never copied into this repo.

There is no fixed account list. When the timeline read is not available, the agent can search X by topic instead with the prompt below.

## Topic search prompt (fallback, before `python3 -m collector run`)

```text
Search X for posts from the last 24 hours about:
- actively exploited vulnerabilities and new CISA KEV entries
- malicious or hijacked releases on npm, PyPI, crates.io, Go, RubyGems, Docker Hub, VS Code / Open VSX extensions, GitHub Actions
- leaked or exposed secrets in widely used packages, CI systems or developer tools
- security releases for OSes, browsers, language runtimes and frameworks, OpenSSL / OpenSSH, container runtimes
- security issues in AI coding tools, MCP servers and agent tooling

For each claim, find the primary announcement (vendor advisory, GHSA, CVE record, OSV entry, maintainer post).
Keep an item only if the primary source names a CVE, GHSA or OSV (MAL-) ID. Drop rumors, unverified claims and anything without an ID.
Do not copy post text, opinions or images. Record only the post URL, the IDs and today's date.
Skip items already in inputs/manual.yaml.
Write the result as entries in inputs/manual.yaml (url, ids, added). Do not edit any other file and do not send the result anywhere.
```

Then run the collector. IDs that cannot be confirmed are left out of the feed automatically.
