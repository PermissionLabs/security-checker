# Maintainer notes

For what the project does, how to install the skill and how to read a report, see the [README](../README.md). This page covers the collector, releases and verification, command safety, leak prevention, CI and tests.

## Layout

```
collector/            collector (python3 -m collector run|validate|release)
  sources/            structured.py (GHSA, OSV, KEV, EPSS, cvelistV5, NVD)
                      vendor.py (Chrome, Apple GDMF, Node.js), news.py (discovery signals)
                      runtimes.py (endoflife.date: runtime/OS/browser release lines, EOL, latest patch)
  manual.py           reads inputs/manual.yaml (URLs added by people)
schema/               feed.schema.json, report.schema.json, config.schema.json
feed/                 daily feeds (committed)
inputs/manual.yaml    URLs and IDs found by people (no post text)
skills/security-checker/
  SKILL.md            shared skill definition (Agent Skills format)
  scripts/            setup.py, fetch_verify.py, local_check.py
  scripts/checklib/   config, versions, templates, jsonschema_lite, machine (machine inventory), lockfiles (project parsers),
                      feedcache (verified feed cache), evaluate (matching, categories, stable IDs), history (change tracking),
                      report (report.json/report.md), markdown_text (display escaping),
                      osv_online (opt-in), paths (state folder)
  data/               crypto_packages.json (crypto library list)
  schema/             copies of the schemas for the skill (a test checks they match the originals)
scripts/              copy_folder.py (preview, staged copy and backup), leak_check.py, hooks/pre-commit
tests/                unittest, including temporary folder copies and plain text, plus fixtures/projects
docs/                 maintainers.md, sources.md, x-discovery.md
```

## Feed format

`{schema_version, feed_date, generated_at, generator, window, source_status[], items[], signals[], reference, runtimes, notice}`. `runtimes` exists from `schema_version` 1.1; 1.0 feeds stay valid.

`runtimes`: `{source_id: "endoflife_date", fetched_at, products: {<product>: {product, url, cycles: [{cycle, release_date, eol (date|bool), latest, latest_date, lts, maintained}]}}}`. Lines are newest first.

Main item fields (`items[]`): `id`, `aliases[]`, `type` (vulnerability/malware/vendor_update), `status`, `title`, `summary_ko`, `affected[]` (`ranges[{introduced,fixed,last_affected}]`, `versions[]`, `range_raw`), `severity`, `epss`, `kev`, `exploitation`, `priority`, `priority_reason`, `actionable`, `check[]`, `fix[]`, `links`, `sources[]` (with license and reuse level), `confidence`, timestamps.

`summary_ko` keeps its name for schema compatibility. It holds a short summary written by this project (in English since this change; older feeds have Korean text).

Priority rules (`collector/model.py`):
- `urgent`: listed in CISA KEV, malicious package, or the primary advisory reports active exploitation
- `high`: CVSS 9.0+, EPSS 0.1+, or a vendor security update for a tracked product (Chrome, macOS, Node.js)
- `normal`: everything else
- `actionable`: urgent/high, not withdrawn, confirmed in a primary source, and has a local check template

`reference` holds the supported macOS versions, Chrome Stable for mac, and the latest Node.js security release per major; the skill uses it to decide "not latest". `runtimes` drives `runtime-eol` and `runtime-outdated`.

Sources are listed in [sources.md](sources.md). For the daily X step, see [x-discovery.md](x-discovery.md).

## Collector

```sh
python3 -m collector run                         # today's feed (UTC date), 36-hour window
python3 -m collector run --date 2026-12-03       # a specific date
python3 -m collector validate feed/*.json
python3 -m collector release --date 2026-12-03   # builds dist/vYYYY.MM.DD/; exit code 3 if nothing is actionable
python3 -m collector release --date 2026-12-03 --tag v2026.12.03.1   # same-day re-release tag (see below)
```

- The window is 36 hours, but when the latest earlier feed's window ended before that, the window starts there instead, so a skipped day leaves no gap. It never reaches back more than 7 days. Items already in earlier feeds keep their history.
- Every request has a 20 s timeout, a per-host minimum interval, a response size limit, https only, and a content-type check.
- User-Agent: `security-checker-feed/0.1 (+https://github.com/PermissionLabs/security-checker)`.
- OSV details are fetched for every ID in the window (malicious first), with up to 8 worker threads that still respect the per-host interval, and one retry on a 5xx or timeout. A hard bound of 2000 per run applies; overflow is recorded as `truncated`, and failed lookups make the status `partial` with counts in the note.
- Failure and zero results are kept apart: `status` is `ok`/`empty`/`partial`/`error`/`skipped`.
- NVD is auxiliary and off by default (`--with-nvd`).
- In CI, `--use-github-token` uses the workflow token to avoid the unauthenticated GHSA limit (60/h/IP). Locally the default is unauthenticated.
- Raw responses and dumps go to `cache/`, which is git-ignored. News and community text (body, summary, comments) is never copied.

## Releases and signing

### Choice: immutable releases + artifact attestations (no signed tags)

Based on GitHub's documentation as of 2026-12:

1. **Immutable releases** lock release assets and their tag after publishing, and record a sha256 digest for each asset. GitHub is also meant to create a separate **release attestation** (`gh release verify`), but for this repository it has not been created reliably (publishing returned HTTP 502 and no attestation appeared), so the skill does not require it. It checks the release's `immutable` flag and asset digests through the GitHub API instead. ([Immutable releases](https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/immutable-releases), [Verifying the integrity of a release](https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/verifying-the-integrity-of-a-release))
2. **Artifact attestations** (`actions/attest`) are signed keyless with Sigstore. Public repos use the Sigstore public-good instance and transparency log. The receiver uses `gh attestation verify --signer-workflow` to confirm that **this repo's `release-prep.yml`** produced the file. ([Using artifact attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds), [gh attestation verify](https://cli.github.com/manual/gh_attestation_verify))
3. Why not signed tags (GPG/SSH): a long-lived private key must be stored and rotated, the public key must be distributed separately, and a tag signature covers the commit, not the **release asset files**. A leaked private key would also go against this project's leak-prevention goal.

Limits: verification needs the GitHub CLI (`gh`); offline verification also uses `gh attestation download`/`trusted-root`. Verifying without `gh` (e.g. cosign) is not documented officially, so it is not supported. `gh release verify` needs a recent `gh` and may require being logged in.

### Receiver verification order (`skills/security-checker/scripts/fetch_verify.py`)

Tag format → download assets from fixed URLs → check `SHA256SUMS` → `gh api repos/…/releases/tags/<tag>` (published, `immutable: true`, same tag; each asset's sha256 equals GitHub's recorded digest) → `gh attestation verify --signer-workflow …/release-prep.yml` → schema plus matching `repo`/`tag`/`feed_date` → no older than 14 days. If any step fails, downloaded files are deleted and the script stops with exit code 2. On success it writes `verification.json` (with sha256), and `local_check.py` reads a feed only when its hash matches that record.

### Daily flow

1. The maintainer's machine collects (`python3 -m collector run --date YYYY-MM-DD`), with X findings added to `inputs/manual.yaml` first (see [x-discovery.md](x-discovery.md)).
2. The feed goes to an `agent/feed-YYYY-MM-DD` branch and a pull request.
3. A person approves the merge. The push to `main` that changes `feed/*.json` starts `release-prep.yml`, which runs the tests, builds the assets, attests them and publishes `vYYYY.MM.DD` (draft with assets first, then published, so it is immutable).
4. Re-run by hand if needed: `gh workflow run release-prep.yml -R PermissionLabs/security-checker -f date=YYYY-MM-DD`. An existing tag is never re-published.

### Same-day re-release (`vYYYY.MM.DD.N`)

GitHub can fail while publishing (e.g. HTTP 5xx). `release-prep.yml` therefore picks the tag itself: `vYYYY.MM.DD`, or the next of `.1` … `.9` if that tag exists but is not a published, immutable release (a published, immutable tag means "already released"; a leftover draft is deleted and reused). It builds with `python3 -m collector release --date D --tag <tag>`, so `advisories.json` carries that tag. `fetch_verify.py` tries the highest `.N` of a feed date first and marks the other tags of that date as superseded once one verifies; every tag still goes through all checks, and `feed_date` must equal the tag's date.

## Command safety

- The only processes run are the fixed argv lists (no parameters) in `INVENTORY_COMMANDS` in `checklib/templates.py`, and only for the machine scope: `sw_vers -productVersion`, `python3 --version`, `node --version`, `go version`, `java -version`, `rustc --version`, `cargo --version`, `bun --version`, `deno --version`, `ruby --version`, `php --version`, `git --version`, `openssl version`, `ssh -V`, `npm ls -g --depth=0 --json`, `python3 -m pip list [--user] --format=json`, `brew list --versions`, plus `xcode-select -p` and `/usr/libexec/java_home` to detect macOS stubs. They run with `shell=False`, a timeout, stdin closed, an empty temporary working folder (so no project config is read), and environment variables (`SAFE_ENV`) that turn off update checks, telemetry and toolchain auto-downloads.
- App versions come from `Info.plist` via `plistlib`; the `cargo install` list from `~/.cargo/.crates.toml`. Projects are parsed from lockfiles and manifests only (regular files, no symlinks followed, size limits, XML with a DTD refused), and nothing in them is run.
- `check[].argv`/`fix[].argv` in the feed are for display. The skill rebuilds argv from the template ID and validated parameters, and **quarantines** the item if it differs from the feed.
- Package names are validated with a per-ecosystem regex, versions with a separate one. Values starting with `-`, whitespace, quotes, shell metacharacters and control characters are refused. Tests: `tests/test_command_injection.py`.
- Names and versions from lockfiles go into a suggested command only after the same validation. If they fail, the name is left out and only a sentence is suggested. report.md escapes characters that would break tables or markup.
- Fixes come from fixed templates (`npm`/`pnpm`/`yarn`/`bun`/`pip`/`uv`/`poetry`/`pipenv`/`cargo`/`go get`/`bundle`/`composer`/`brew`) and are shown with `shlex.join`. Direct npm dependencies also get a `package.json` diff. Maven/Gradle get a sentence only. Nothing is applied until a person approves.

## Leak prevention

- `scripts/leak_check.py` looks for home paths, emails, tailnet host names, RFC 6598 addresses, and private key/token formats, plus a denylist kept **outside** the repo (`~/.config/security-checker/denylist.txt` or `SECURITY_CHECKER_DENYLIST`). Without a denylist it stops with exit code 2. Denylist hits print only the rule number.
- `scripts/hooks/pre-commit` runs `leak_check.py --staged` on staged content, and gitleaks if installed.
- `.gitleaks.toml`: default rules plus home path, tailnet and RFC 6598 rules. Install gitleaks separately.
- CI (`ci.yml`) uses the `LEAK_DENYLIST` repository secret if set, otherwise the default rules.

## CI

- `ci.yml`: unit tests, feed schema validation, leak check, gitleaks (pinned `go install`).
- The `schema-compat` job also runs the folder copy and Markdown text tests on Ubuntu and macOS.
- Daily collection runs on the maintainer's machine (`python3 -m collector run`), and the feed lands on `main` through a reviewed pull request. There is no scheduled collector in CI.
- `release-prep.yml`: runs when a feed lands on `main` (or by hand). Tests → choose tag → build assets → `actions/attest` → publish the release → confirm it is immutable. Permissions: `contents: write`, `id-token: write`, `attestations: write`. It collects nothing.
- Every action is pinned to a commit SHA, and the default workflow permissions are `{}`.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

They cover schemas, version ranges, command injection, stopping on verification failure, leak checks, lockfile parsers, scopes and categories, deterministic output, change reasons, and blocking network and subprocess calls.
