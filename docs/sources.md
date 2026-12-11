# Sources

`tier`: primary (vendor/project/CNA/government) · secondary (aggregator/security vendor) · community.
`reuse`: `full` (may republish under the license, with attribution) · `facts` (IDs, versions, dates, our own summary, link) · `link` (title + link only).

| source_id | Endpoint | Tier | License | Reuse | Limits we apply |
|---|---|---|---|---|---|
| ghsa | `https://api.github.com/advisories?type=reviewed\|malware&sort=updated` | primary | CC-BY-4.0 | full | ≤3 pages per type, 1 req/s; unauthenticated locally (60/h/IP), workflow token in CI |
| ghsa_repo | `https://api.github.com/repos/{anthropics/claude-code,openai/codex}/security-advisories` | primary | CC-BY-4.0 | full | 1 request per repo |
| osv | `https://osv-vulnerabilities.storage.googleapis.com/{eco}/modified_id.csv` (Range 128 KiB) + `https://api.osv.dev/v1/vulns/{id}` | secondary | per record (MAL Apache-2.0, RUSTSEC CC0, GO/PYSEC CC-BY-4.0) | facts / full by prefix | every ID in the window (≤2000 detail fetches per run, ≤8 threads, one retry), 4 req/s |
| cisa_kev | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | primary | CC0-1.0 | full | 1 request |
| epss | `https://api.first.org/data/v1/epss?cve=…` | primary | EPSS (attribution) | facts | 50 CVEs per request |
| cvelist | `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json`, `https://cveawg.mitre.org/api/cve/{id}` | primary | CVE Terms of Use | facts | ≤25 records per run |
| nvd | `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=…` | primary | NVD terms | facts | off by default; ≤3 per run, 6.5 s apart |
| chrome_releases | `https://chromereleases.googleblog.com/feeds/posts/default/-/Stable%20updates` | primary | unspecified | facts | 1 request; desktop posts only |
| chrome_versionhistory | `https://versionhistory.googleapis.com/v1/chrome/platforms/mac/channels/stable/versions/all/releases` | primary | unspecified | facts | 1 request; newest version offered to at least half of a fraction group |
| apple_gdmf | `https://gdmf.apple.com/v2/pmv` | primary | unspecified | facts | 1 request; versions only |
| nodejs_dist | `https://nodejs.org/dist/index.json` | primary | unspecified | facts | 1 request |
| nodejs_rss | `https://nodejs.org/en/feed/vulnerability.xml` | primary | unspecified | link | 1 request |
| nodejs_securitywg | `https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json` | primary | unverified | facts | 1 request; CVE IDs only |
| geeknews | `https://news.hada.io/rss/news` | community | no reuse license found | link | ≤1 fetch per 6 h, conditional GET, keyword filter |
| hn_algolia | `https://hn.algolia.com/api/v1/search_by_date` | community | unspecified | link | 4 queries, title-only search, points ≥ 20 |
| kisa_boho | `https://www.boho.or.kr/kr/rss.do?bbsId=B0000133` | primary | KOGL not confirmed | link | 1 request |
| blog_socket / blog_stepsecurity / blog_aikido / blog_snyk | Atom/RSS feeds listed in `collector/sources/news.py` | secondary | unverified | link | 1 request each, keyword filter |
| manual_inputs | `inputs/manual.yaml` | community | n/a | link | published only after every ID is confirmed |
| endoflife_date | `https://endoflife.date/api/v1/products/{product}/` for python, nodejs, go, eclipse-temurin, rust, ruby, php, bun, deno, git, openssl, macos, ubuntu, debian, alpine, fedora, firefox | secondary | MIT (endoflife-date/endoflife.date) | full | 1 request per product (17), ≤60 release lines each; only cycle, EOL date/flag, latest patch, dates, LTS/maintained flags are kept |

Skill side (not the collector):

| Use | Endpoint | Terms | What is sent | Default |
|---|---|---|---|---|
| Release download/verification | `https://github.com/PermissionLabs/security-checker/releases/download/...`, `https://api.github.com/repos/PermissionLabs/security-checker/releases` | GitHub terms | nothing but the request for the public release | on (step 1) |
| `--online-osv` | `https://api.osv.dev/v1/querybatch`, `https://api.osv.dev/v1/vulns/{id}` | [OSV.dev API](https://google.github.io/osv.dev/api/); record data under each source's license (see NOTICE.md) | (ecosystem, package name, version) triples and the advisory IDs returned; no paths, file names, project names, host or user names | **off** (opt-in) |

Notes on endoflife.date: the project's data and code are MIT licensed ([LICENSE](https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE)); the API is free and unauthenticated. We keep facts only (versions and dates) and link each product page. Java lines use the `eclipse-temurin` product as the reference OpenJDK build; other vendors (Oracle, Corretto, Zulu) may have different support dates.

Excluded on purpose: BleepingComputer (terms forbid republication), Reddit (API approval, robots), automated X collection (paid API, terms), Apple web page scraping (site terms).
