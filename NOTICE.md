# NOTICE — data sources and attribution

The code in this repository is MIT licensed (see LICENSE). The data in `feed/` and in release assets is derived from the sources below, each under its own terms. Per-item terms are also recorded in every item's `sources[]` (`license`, `reuse`).

This feed is provided without any warranty of completeness or accuracy. Always confirm with the linked primary source.

| Source | Terms | What we reuse |
|---|---|---|
| GitHub Advisory Database (REST API) | [CC BY 4.0](https://github.com/github/advisory-database/blob/main/LICENSE.md) | IDs, version ranges, severity, advisory titles. **Changes:** summaries are rewritten in Korean by this project; fields are normalized. |
| OSV.dev | Per record, by ID prefix ([OSV data sources](https://google.github.io/osv.dev/data)) | IDs, ranges, versions; titles only where the record license allows full reuse. |
| ↳ OpenSSF malicious-packages (`MAL-`) | Apache-2.0 | as above |
| ↳ RustSec (`RUSTSEC-`) | CC0-1.0 | as above |
| ↳ Go vulnerability DB (`GO-`), PyPA (`PYSEC-`) | CC BY 4.0 | as above (summaries rewritten) |
| CISA Known Exploited Vulnerabilities | [CC0](https://github.com/cisagov/kev-data) | CVE IDs, vendor/product, dates. No endorsement by CISA is implied. |
| FIRST EPSS | [EPSS](https://www.first.org/epss) | Scores and percentiles. **See EPSS at https://www.first.org/epss** |
| CVE List V5 / CVE Services | [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse) | CVE IDs, publication dates, CNA CVSS. No description text is copied. |
| NVD (auxiliary, off by default) | [NVD terms](https://nvd.nist.gov/developers/terms-of-use) | CVSS only when enabled. **This product uses the NVD API but is not endorsed or certified by the NVD.** |
| Chrome Releases, Chrome VersionHistory API | Google | Version numbers, CVE IDs, "in the wild" flag; link to the post. No post text. |
| Apple GDMF | Apple | macOS version numbers only; link to Apple's security releases page. No Apple web pages are scraped. |
| Node.js dist index, vulnerability RSS, nodejs/security-wg | OpenJS Foundation / Node.js | Version numbers, security flags, CVE IDs, links. No description text. |
| GeekNews, Hacker News, KISA 보호나라, Socket, StepSecurity, Aikido, Snyk blogs | Site terms | **Title and link only** (discovery signals). No body, summary or comments. |
| endoflife.date (API v1) | [MIT](https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE), © endoflife.date contributors | Release-line names, EOL dates/flags, latest patch versions and dates, LTS/maintained flags (`runtimes` section). Java uses the Eclipse Temurin line as the reference. |
| OSV.dev API (skill, opt-in `--online-osv` only) | [OSV data sources](https://google.github.io/osv.dev/data) per record | Queried at run time on the user's machine; IDs, ranges and severity are used locally and are not redistributed by this project. |

Malicious-package indicators (download URLs, domains, hashes) from upstream records are not copied into the feed.

Removal or correction requests: open a GitHub issue in this repository.
