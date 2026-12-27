<div align="center">

```text
+----------------------------------------------------+
|                  security-checker                  |
|                                                    |
| daily feed  ->  verify  ->  check  ->  you approve |
+----------------------------------------------------+
```

**A daily, signed security feed, and an agent skill that checks your machine and projects against it.**

[![release](https://github.com/PermissionLabs/security-checker/actions/workflows/release-prep.yml/badge.svg)](https://github.com/PermissionLabs/security-checker/actions/workflows/release-prep.yml)
[![latest release](https://img.shields.io/github/v/release/PermissionLabs/security-checker?label=feed&color=2ea44f)](https://github.com/PermissionLabs/security-checker/releases/latest)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
![python](https://img.shields.io/badge/python-3.11%2B-3776AB)
![dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
<br>
![Claude Code](https://img.shields.io/badge/Claude_Code-supported-D97757)
![Codex](https://img.shields.io/badge/Codex-supported-111111)
![Antigravity](https://img.shields.io/badge/Antigravity-supported-4285F4)

</div>

---

## Install

Before installing or updating, check `python3 --version` (3.11+), `git --version`, `gh --version` and `gh auth status --hostname github.com`. Use a GitHub CLI with `gh attestation verify --signer-workflow` support for release verification. If signed out, run `gh auth login` yourself.

Paste this into Claude Code, Codex or Antigravity:

```text
Install the security-checker skill by following https://github.com/PermissionLabs/security-checker/blob/main/INSTALL.md
```

Your agent clones the repo, copies the skill to the right folder for its tool, and fills a local cache with the last 90 days of verified releases. Paste the same line again to update.

[Step 3 of the install guide](INSTALL.md) previews the physical paths before copying. Each update saves the previous folder, including local edits, beside `skills/`. Keep the optional receipt locally for the installed version, destination and exact backup path. The guide explains how to restore a backup.

## Usage

Ask your agent:

| You say | It checks |
|---|---|
| `run a security check` | this machine (OS, runtimes, global packages, crypto libraries, browsers) plus your saved projects |
| `check ~/code/my-app for vulnerabilities` | one project, from its lockfiles |
| `check every project under ~/code` | all projects found under that folder (shallow scan) |
| `what changed since my last security check?` | the diff against the previous run |

Projects you pick at install are saved per machine, so every run checks the same list; say `also check ~/code/x` to add one.

Every run does the same thing:

```
fetch today's release ─▶ verify signature ─▶ add to local 90-day cache
        ─▶ check machine + projects ─▶ compare with last run ─▶ propose fixes ─▶ you approve
```

Nothing is changed until you approve a specific fix. Nothing is sent anywhere.

### Reading the report

The final `report:` line gives the path to `<state>/runs/<date>/<time>/report.md`. Open `report.json` beside it for the original values. The [install guide](INSTALL.md#saved-reports) lists state locations and overrides.

Check the timestamp, input status and scope at the top first. A zero in **Summary** counts findings only. Check **Not checked** for missing data even when the total is zero.

| Saved report text | Meaning | JSON field |
|---|---|---|
| UNVERIFIED development input | The saved input lacks verified status. | `header.input.verification` is `UNVERIFIED` |
| First run | No comparison was made. | `changes.compared` is false |
| No changes | A comparison found no changes. Existing findings can remain. | `changes.compared` is true and `changes.entries` is empty |
| Out of scope | A previous item left the comparison scope. This does not establish a fix. | `changes.counts.out_of_scope` |
| No projects checked | The report covers no projects. | `scope.projects` is empty |
| No findings | The named scope has no recorded findings. Some items may still lack data. | `findings` by scope |
| Machine excluded / Not checked (--no-machine) | The machine was outside the requested scope. | `scope.machine` is false |
| Not checked section | Read each item and reason. “None” means no gaps were listed. | `unchecked` and `quarantined` |

The six sections appear in this order.

| Section | What it tells you |
|---|---|
| **Summary** | counts by scope (`machine` / `project`) × priority (`urgent` · `high` · `normal` · `low`) |
| **Changes** | counts since the previous run and reasons for each change |
| **Machine** | problems with your computer itself |
| **Project** | problems per project, from its lockfiles |
| **Fixes** | suggested actions with their affected locations, waiting for your approval |
| **Not checked** | what could not be checked, and why |

Use the stable ID (`SC-…`) to follow a finding across version changes. **Fixes** groups suggestions by ecosystem and package across locations and advisories. Findings without suggestions have no list item, so the count can differ from **Summary**. For long values or line breaks that are shortened or flattened in a Markdown table, consult the corresponding entry in `report.json`.

Each finding has one of these categories: `malicious-package`, `dependency-vuln`, `crypto-library`, `runtime-eol`, `runtime-outdated`, `os-browser`, `config`.

<details>
<summary><b>What gets checked</b></summary>

- **Machine:** OS version; `python3`, `node`, `go`, `java`, `rustc`/`cargo`, `bun`, `deno`, `ruby`, `php`, `git`; global `npm`, `pip`, `brew`, `cargo install` packages; OpenSSL/LibreSSL and OpenSSH; Chrome, Firefox, Safari, Edge, Brave.
- **Projects (files only):** `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements*.txt`, `go.mod`/`go.sum`, `Cargo.lock`, `gradle.lockfile`, `pom.xml`, `Gemfile.lock`, `composer.lock`, `.github/workflows/*.yml`, plus runtime pins such as `.nvmrc`, `.python-version`, `.tool-versions` and `rust-toolchain`.
- Project build tools and package managers are **never run**, because they can execute code from the project.

</details>

<details>
<summary><b>Optional: full OSV lookup</b></summary>

The daily release only has what is new that day, so by default the skill checks against the releases it has cached over the last 90 days. To check older vulnerabilities as well, ask for an online OSV check. It sends only `(ecosystem, name, version)` tuples to `api.osv.dev`. It never sends paths, project names or hostnames. This is off unless you turn it on.

</details>

## The feed

A new release, `vYYYY.MM.DD`, comes out every day that has new items. The maintainer researches and assembles each feed, it is reviewed in a pull request, and a GitHub Actions workflow signs and publishes it once it is merged.

| Asset | For |
|---|---|
| `advisories.json` | the skill: every item of the day plus a runtime end-of-life table |
| `release-notes.md` | people: what needs action today |
| `SHA256SUMS` | integrity |

Releases are [immutable](https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/immutable-releases), and their assets have a keyless [Sigstore attestation](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds) from `release-prep.yml`. The skill refuses a release that fails any of these checks.

**Sources:** OSV (including malicious packages), GitHub Advisory Database, CISA KEV, EPSS, CVE, Chrome Releases, Apple software versions, Node.js security releases, and runtime support data from endoflife.date. News sites (GeekNews, Hacker News, KISA, supply-chain security blogs) add titles and links only. See [docs/sources.md](docs/sources.md) for each source's license.

## Security model

- **Suggests, never applies.** Fix commands come from fixed templates and validated package names. Text in the feed is never run.
- **Verify, or stop.** Checksums, GitHub's immutable flag and asset digests, and the Sigstore signature from `release-prep.yml` must all match before the skill reads anything.
- **Local only.** No telemetry. Reports and history stay in your state folder.
- **Zero dependencies.** The collector and the skill use only the Python standard library.

## More

Maintainer docs: [docs/maintainers.md](docs/maintainers.md) · Report a vulnerability: [SECURITY.md](SECURITY.md) · Wrong or withdrawn item: open an issue · Attribution: [NOTICE.md](NOTICE.md) · License: MIT

<sub>This feed may be incomplete or wrong. Always check the primary source linked from each item.</sub>
