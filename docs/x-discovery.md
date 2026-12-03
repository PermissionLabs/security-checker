# Discovering items on X (Twitter)

The collector does not scrape X automatically: the API is costly, the terms are restrictive, and mirrors break often.
Instead, a feed maintainer checks X once a day with an agent that can read it (for example Codex), and adds only what they find to `inputs/manual.yaml`.
The collector adds a link to the feed only after it confirms the IDs in a primary source (CVE Services, GHSA, OSV).

## Accounts to watch

Public accounts only. Maintainers fill this in.

```yaml
handles: []
```

## Agent prompt (once a day)

```text
From the last 24 hours of posts by the public X accounts below, find news about security vulnerabilities, malicious packages and urgent security updates.
For each item, extract only the post URL and the CVE / GHSA / OSV (MAL-) IDs named in the post or in the primary advisory it links to.
Drop items with no ID. Do not copy post text, author opinions or images.
Output only in the entries format of inputs/manual.yaml (url, ids, added). Do not edit files directly or send the result anywhere else.
Accounts: <list of handles>
```

Review the output, paste it into `inputs/manual.yaml`, and run the collector.
