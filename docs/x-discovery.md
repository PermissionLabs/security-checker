# Discovering items on X (Twitter)

The collector does not scrape X: the API is costly, the terms are restrictive, and mirrors break often.
Instead, before each daily collection, the maintainer's agent (one that can read X, for example Codex) searches X by topic, verifies each claim against a primary source, and adds only IDs and links to `inputs/manual.yaml`.
The collector then adds a link to the feed only after it confirms every ID in a primary source (CVE Services, GHSA, OSV).

There is no fixed account list. The agent searches by topic and judges sources itself.

## Agent prompt (once a day, before `python3 -m collector run`)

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
