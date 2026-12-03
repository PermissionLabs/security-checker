# security-checker

매일 공개 소스에서 보안 피드를 만들고, Claude Code·Codex·Antigravity 스킬로 그 피드를 받아 **자기 환경을 점검**하는 프로젝트입니다.
A daily, public-source security feed plus an agent skill that checks your own machine against it and proposes fixes for you to approve.

- 수집기: Python 표준 라이브러리만 씁니다(외부 의존성 0).
- 피드: `feed/YYYY-MM-DD.json` (스키마 `schema/feed.schema.json`).
- 릴리스: 조치할 항목이 있는 날에만 `vYYYY.MM.DD`. 자산은 `advisories.json`(스킬용: 그날 전체 항목 + 런타임 지원 표), `release-notes.md`(사람용: 조치 대상만), `SHA256SUMS`.
- 스킬: `skills/security-checker/`. 받기 → 서명 검증 → 로컬 캐시에 누적(기본 90일) → machine·project 점검 → 직전 실행과 비교 → 수정 제안 → **사람이 승인**. 자동 적용, 텔레메트리, 외부 전송은 없습니다(옵트인 `--online-osv`만 예외).

> 이 피드는 완전성·정확성을 보증하지 않습니다. 각 항목의 1차 출처 링크를 확인하세요. 출처 표시와 라이선스는 [NOTICE.md](NOTICE.md)에 있습니다.

## 구성

```
collector/            수집기 (python3 -m collector run|validate|release)
  sources/            structured.py (GHSA, OSV, KEV, EPSS, cvelistV5, NVD)
                      vendor.py (Chrome, Apple GDMF, Node.js), news.py (발견 신호)
                      runtimes.py (endoflife.date: 런타임·OS·브라우저 지원 라인, EOL, 최신 패치)
  manual.py           inputs/manual.yaml 처리 (사람이 넣은 URL)
schema/               feed.schema.json (피드와 advisories.json), report.schema.json (스킬의 report.json)
feed/                 일일 피드 (커밋 대상)
inputs/manual.yaml    사람이 발견한 URL과 ID만 (본문 금지)
skills/security-checker/
  SKILL.md            공용 스킬 정의 (Agent Skills 형식)
  scripts/            fetch_verify.py, local_check.py
  scripts/checklib/   versions, templates, jsonschema_lite, machine (machine 인벤토리), lockfiles (project 파서),
                      feedcache (검증된 피드 누적), evaluate (매칭·분류·안정 ID), history (변경 추적),
                      report (report.json/report.md), osv_online (옵트인), paths (상태 폴더)
  data/               crypto_packages.json (암호화 라이브러리 목록)
  schema/             스킬용 스키마 사본 (테스트가 원본과 같은지 확인)
scripts/              leak_check.py, hooks/pre-commit
tests/                unittest (스키마, 버전 범위, 명령 주입, 검증 실패 시 중단, 유출 검사, lockfile 파서,
                      범위·분류, 결정적 출력, 변경 원인, 네트워크·프로세스 차단) + fixtures/projects (가짜 패키지명)
.github/workflows/    ci.yml, daily-collect.yml, release-prep.yml
docs/sources.md       소스별 엔드포인트, 라이선스, 재사용 수준
```

## 데이터 소스

소스별 엔드포인트·티어·라이선스·재사용 수준은 [docs/sources.md](docs/sources.md)에 있고, 같은 정보가 피드의 `source_status[]`와 항목의 `sources[]`에 들어갑니다.

- **구조화 소스**: OSV(악성 패키지 `MAL-`, RustSec·Go·PyPA 포함), GHSA REST(무인증, npm·PyPI·Go·crates.io·Actions·Maven·RubyGems·Packagist·NuGet), CISA KEV, EPSS, cvelistV5/CVE Services, Chrome Releases + VersionHistory API, Apple GDMF(버전 목록만), Node.js dist index·취약점 RSS·security-wg. NVD는 보조이며 기본으로 꺼져 있습니다(`--with-nvd`).
- **런타임 지원 표**: endoflife.date API v1(MIT)에서 python, nodejs, go, eclipse-temurin(Java), rust, ruby, php, bun, deno, git, openssl, macos, ubuntu, debian, alpine, fedora, firefox의 라인별 EOL·최신 패치를 받아 피드의 `runtimes`에 넣습니다.
- **발견 신호**(제목과 링크만): GeekNews Atom(보안 키워드 필터, 6시간에 최대 1회, 조건부 GET), Hacker News Algolia API, KISA 보호나라 RSS, 공급망 보안 블로그 RSS(Socket, StepSecurity, Aikido, Snyk).
- **제외**: BleepingComputer, Reddit, X 자동 수집, Apple 웹페이지 스크래핑.
- **X 등 수동 입력**: `inputs/manual.yaml`에 URL과 ID만 적습니다. 수집기가 모든 ID를 1차 소스(CVE Services, GHSA, OSV)에서 확인한 뒤에만 링크로 반영합니다. X 발견 루틴은 [docs/x-discovery.md](docs/x-discovery.md)를 봅니다.
- 뉴스·커뮤니티 원문(본문, 요약, 댓글)은 복사하지 않습니다. 원본 응답과 덤프는 `cache/`에 두며 `.gitignore`로 커밋에서 제외합니다.

## 피드 형식

`{schema_version, feed_date, generated_at, generator, window, source_status[], items[], signals[], reference, runtimes, notice}` (`schema_version` 1.1부터 `runtimes`가 붙습니다. 1.0 피드도 계속 유효합니다.)

`runtimes`: `{source_id: "endoflife_date", fetched_at, products: {<제품>: {product, url, cycles: [{cycle, release_date, eol(날짜|bool), latest, latest_date, lts, maintained}]}}}`. 라인은 최신순입니다.

항목(`items[]`)의 주요 필드: `id`, `aliases[]`, `type`(vulnerability/malware/vendor_update), `status`, `title`, `summary_ko`(직접 쓴 한국어 요약), `affected[]`(`ranges[{introduced,fixed,last_affected}]`, `versions[]`, `range_raw`), `severity`, `epss`, `kev`, `exploitation`, `priority`, `priority_reason`, `actionable`, `check[]`, `fix[]`, `links`, `sources[]`(라이선스·재사용 수준 포함), `confidence`, 시각 필드.

우선순위 규칙(`collector/model.py`):
- `urgent`: CISA KEV 등재, 악성 패키지, 1차 공지에 실제 악용 언급
- `high`: CVSS 9.0 이상, EPSS 0.1 이상, 추적 제품(Chrome·macOS·Node.js)의 벤더 보안 업데이트
- `normal`: 그 외
- `actionable`: urgent/high이고, 철회되지 않았고, 1차 확인이 있으며, 로컬 점검 템플릿이 있는 항목

`reference`에는 macOS 지원 버전 목록, Chrome mac 안정판, Node.js 메이저별 최신 보안 릴리스가 들어가며, 스킬이 "최신 아님"을 판단하는 데 씁니다. `runtimes`는 EOL(`runtime-eol`)과 같은 라인 최신 패치 미적용(`runtime-outdated`) 판단에 씁니다.

## 수집기

```sh
python3 -m collector run                      # 오늘 피드 (UTC 날짜), 36시간 창
python3 -m collector run --date 2026-12-03    # 특정 날짜
python3 -m collector validate feed/*.json
python3 -m collector release --date 2026-12-03   # dist/vYYYY.MM.DD/ 생성. 조치 항목이 없으면 종료 코드 3
```

- 모든 요청에 timeout(20초), 호스트별 최소 간격(rate limit), 응답 크기 상한, https 강제, content-type 확인을 둡니다.
- User-Agent는 `security-checker-feed/0.1 (+https://github.com/PermissionLabs/security-checker)`입니다.
- OSV 상세 조회는 실행당 최대 80건(악성 60, 기타 20)입니다. 넘치면 `source_status`에 `truncated`로 남깁니다.
- 실패와 0건을 구분합니다: `status`는 `ok`/`empty`/`partial`/`error`/`skipped`입니다.
- CI에서는 GHSA 무인증 한도(60/h/IP)를 피하려고 `--use-github-token`으로 워크플로 토큰을 씁니다. 로컬 기본값은 무인증입니다.

## 릴리스와 서명

### 선택: immutable releases + artifact attestations (서명 태그는 쓰지 않음)

근거(2026-12 GitHub 공식 문서 기준):

1. **Immutable releases**는 발행 후 릴리스 자산과 연결된 태그를 바꾸거나 지울 수 없게 하고, 발행 시 태그·커밋 SHA·자산을 담은 **release attestation**을 자동으로 만듭니다. `gh release verify <tag>`와 `gh release verify-asset <tag> <file>`로 확인합니다. ([Immutable releases](https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/immutable-releases), [Verifying the integrity of a release](https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/verifying-the-integrity-of-a-release))
2. **Artifact attestations**(`actions/attest`)는 키 없이(keyless) Sigstore로 서명합니다. 공개 리포는 Sigstore public-good 인스턴스와 투명성 로그를 씁니다. 받는 쪽은 `gh attestation verify --signer-workflow`로 **이 리포의 `release-prep.yml`이 만든 파일인지**까지 확인합니다. ([Using artifact attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds), [gh attestation verify](https://cli.github.com/manual/gh_attestation_verify))
3. 서명 태그(GPG/SSH)를 고르지 않은 이유: 오래 쓰는 개인 키를 보관·교체해야 하고, 공개 키를 따로 배포해야 하며, 태그 서명은 커밋을 덮을 뿐 **릴리스 자산 파일**을 직접 덮지 않습니다. 개인 키 유출 위험도 이 프로젝트의 유출 방지 목표와 맞지 않습니다.

한계: 검증에 GitHub CLI(`gh`)가 필요합니다(문서상 오프라인 검증도 `gh attestation download`/`trusted-root`를 씁니다). `gh` 없이 cosign 등으로 검증하는 방법은 공식 문서에서 확인하지 못해 지원하지 않습니다. `gh release verify`는 최신 `gh`가 필요하고 로그인 상태를 요구할 수 있습니다.

### 받는 쪽 검증 순서 (`skills/security-checker/scripts/fetch_verify.py`)

태그 형식 → 고정 URL에서 자산 다운로드 → `SHA256SUMS` 대조 → `gh release verify` → `gh release verify-asset` → `gh attestation verify --signer-workflow …/release-prep.yml` → 스키마와 `repo`/`tag`/`feed_date` 일치 → 14일 이내. 하나라도 실패하면 내려받은 파일을 지우고 종료 코드 2로 멈춥니다. 성공하면 `verification.json`(sha256 포함)을 남기고, `local_check.py`는 이 기록과 해시가 맞을 때만 읽습니다.

### 발행 절차 (사람이 합니다)

```sh
# 1) 자산 빌드 + attestation (CI)
gh workflow run release-prep.yml -R PermissionLabs/security-checker -f date=YYYY-MM-DD
gh run list -R PermissionLabs/security-checker --workflow release-prep.yml --limit 1
gh run download <RUN_ID> -R PermissionLabs/security-checker -n release-assets -D dist/
# 2) 내려받은 파일 확인
gh attestation verify dist/vYYYY.MM.DD/advisories.json -R PermissionLabs/security-checker \
  --signer-workflow PermissionLabs/security-checker/.github/workflows/release-prep.yml
# 3) 초안 릴리스에 자산을 붙인 뒤 발행 (immutable releases가 켜져 있어야 함)
gh release create vYYYY.MM.DD -R PermissionLabs/security-checker --draft --title vYYYY.MM.DD \
  --notes-file dist/vYYYY.MM.DD/release-notes.md \
  dist/vYYYY.MM.DD/advisories.json dist/vYYYY.MM.DD/release-notes.md dist/vYYYY.MM.DD/SHA256SUMS
gh release edit vYYYY.MM.DD -R PermissionLabs/security-checker --draft=false
gh release verify vYYYY.MM.DD -R PermissionLabs/security-checker
```

## 스킬 설치

`skills/security-checker/`는 [Agent Skills 형식](https://agentskills.io/specification)(`SKILL.md` + `scripts/`)이라 세 도구에서 같은 폴더를 씁니다. 요구 사항: `python3` 3.11 이상, `gh`.

```sh
git clone https://github.com/PermissionLabs/security-checker.git
cd security-checker

# Claude Code (개인 스킬)
mkdir -p ~/.claude/skills && cp -R skills/security-checker ~/.claude/skills/

# Codex (사용자 스킬)
mkdir -p ~/.agents/skills && cp -R skills/security-checker ~/.agents/skills/

# Antigravity (전역 스킬)
mkdir -p ~/.gemini/config/skills && cp -R skills/security-checker ~/.gemini/config/skills/
```

프로젝트 단위로 쓰려면 Claude Code는 `<project>/.claude/skills/`, Codex와 Antigravity는 `<project>/.agents/skills/`에 같은 폴더를 둡니다. 경로 출처: [Claude Code skills](https://code.claude.com/docs/en/skills), [Codex skills](https://developers.openai.com/codex/skills), [Antigravity skills](https://antigravity.google/docs/skills). Antigravity의 예전 전역 경로 `~/.gemini/antigravity/skills/`도 문서상 지원됩니다.

설치 후 에이전트에게 "오늘 보안 피드로 점검해 줘"라고 하거나, 직접 실행할 수 있습니다.

```sh
python3 ~/.claude/skills/security-checker/scripts/fetch_verify.py --backfill-days 90   # 처음 한 번: 최근 90일 누적
python3 ~/.claude/skills/security-checker/scripts/fetch_verify.py                      # 이후: 최신 릴리스
python3 ~/.claude/skills/security-checker/scripts/local_check.py \
  --verified-dir <fetch_verify 마지막 줄> --project ~/path/to/project [--scan-root ~/code] [--no-machine]
```

### 점검 범위와 결과

- **machine**: OS 버전, 런타임·툴체인(python3, node, go, java, rustc/cargo, bun, deno, ruby, php, git), 전역 패키지(`npm -g`, pip 전역·사용자, brew, `cargo install`), 암호화·보안 라이브러리(openssl/LibreSSL, OpenSSH 클라이언트), 브라우저(Chrome, Firefox, Safari, Edge, Brave; macOS `Info.plist`).
- **project**: `--project [이름=]경로`(여러 번) 또는 `--scan-root 폴더 --scan-depth N`(얕게 탐색, `node_modules`·`vendor`·`.venv`·심볼릭 링크 폴더 제외). lockfile·매니페스트·런타임 지정 파일만 읽습니다: package-lock.json/npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock(v1·berry), bun.lock, uv.lock, poetry.lock, Pipfile.lock, requirements*.txt(`==` 고정만), go.mod/go.sum, Cargo.lock, gradle.lockfile, pom.xml(명시 버전과 같은 파일의 속성만), Gemfile.lock, composer.lock, `.github/workflows/*.yml`, .nvmrc/.node-version/.python-version/.ruby-version/.java-version/.sdkmanrc/.tool-versions/rust-toolchain(.toml). 빌드 도구·패키지 매니저는 실행하지 않습니다.
- **분류**: `malicious-package`, `dependency-vuln`, `crypto-library`(`skills/security-checker/data/crypto_packages.json`), `runtime-eol`, `runtime-outdated`, `os-browser`, `config`.
- **데이터**: 일일 릴리스는 델타이므로, 검증을 통과한 `advisories.json`을 `<state>/feed-cache/`에 누적(기본 90일, `--cache-days`)해 전체와 대조합니다. `--online-osv`(옵트인, 기본 꺼짐)는 (생태계, 이름, 버전)만 `api.osv.dev` querybatch로 보내 전체 DB와 대조합니다.
- **결과**: `<state>/runs/<날짜>/<시각>/report.json`(`schema/report.schema.json`)과 report.json에서만 렌더링한 `report.md`. 섹션 순서 고정(요약 → 변경 사항 → Machine → Project → 조치 제안 → 점검하지 못한 것), 정렬은 결정적, 타임스탬프는 머리말 한 곳뿐입니다. finding ID(`SC-` + 12자리 해시)는 범위·프로젝트·생태계·패키지·advisory로만 만들어 버전이 바뀌어도 같습니다.
- **변경 추적**: 직전 실행의 `snapshot.json`과 비교해 새로 생김·해결됨·바뀜·그대로를 내고, 원인(새 advisory 추가, 설치 버전 변경, 프로젝트 추가·제거, advisory 내용 변경, advisory 제외, 런타임 EOL 도달, 런타임 기준 데이터 변경)을 붙입니다.
- **상태 폴더**: `SECURITY_CHECKER_STATE_DIR` > `$XDG_STATE_HOME/security-checker` > macOS `~/Library/Application Support/security-checker`, Windows `%LOCALAPPDATA%\security-checker`, 그 외 `~/.local/state/security-checker`. `--state-dir`로 바꿀 수 있고, 리포나 점검 대상 프로젝트 안은 거부합니다.

## 명령 안전

- 실행하는 프로세스는 `checklib/templates.py`의 `INVENTORY_COMMANDS`에 고정된 argv(매개변수 없음)뿐이고 machine 범위에서만 씁니다: `sw_vers -productVersion`, `python3 --version`, `node --version`, `go version`, `java -version`, `rustc --version`, `cargo --version`, `bun --version`, `deno --version`, `ruby --version`, `php --version`, `git --version`, `openssl version`, `ssh -V`, `npm ls -g --depth=0 --json`, `python3 -m pip list [--user] --format=json`, `brew list --versions`, macOS 스텁 확인용 `xcode-select -p`, `/usr/libexec/java_home`. `shell=False`, timeout, stdin 차단, 빈 임시 작업 폴더(프로젝트 설정 파일을 읽지 않도록), 업데이트 확인·텔레메트리·자동 툴체인 다운로드를 끄는 환경 변수(`SAFE_ENV`)를 씁니다.
- 앱 버전은 `Info.plist`를 `plistlib`으로, `cargo install` 목록은 `~/.cargo/.crates.toml`을 읽습니다. 프로젝트는 위 lockfile·매니페스트만 파싱하고(일반 파일만, 심볼릭 링크 따라가지 않음, 크기 상한, DTD가 있는 XML 거부), 그 안의 무엇도 실행하지 않습니다.
- 피드의 `check[].argv`/`fix[].argv`는 표시용입니다. 스킬은 템플릿 ID와 검증한 매개변수로 argv를 다시 만들고, 피드와 다르면 그 항목을 **격리**합니다.
- 패키지명은 생태계별 정규식으로, 버전은 별도 정규식으로 검증합니다. `-`로 시작하는 값, 공백, 따옴표, 셸 메타문자, 제어문자는 거부합니다. 테스트: `tests/test_command_injection.py`.
- lockfile에서 읽은 이름·버전도 같은 규칙으로 검증한 뒤에만 제안 명령에 들어갑니다. 통과하지 못하면 이름을 빼고 문장으로만 제안합니다. report.md에서는 표·마크업을 깨는 문자를 이스케이프합니다.
- 수정 제안은 고정 템플릿(`npm`/`pnpm`/`yarn`/`bun`/`pip`/`uv`/`poetry`/`pipenv`/`cargo`/`go get`/`bundle`/`composer`/`brew`)으로 만들고 `shlex.join`으로 표시만 합니다. npm 직접 의존성은 `package.json` diff도 제안합니다. Maven/Gradle은 문장으로만 제안합니다. 적용은 사람이 승인한 뒤에만 합니다.

## 유출 방지

- `scripts/leak_check.py`: 홈 경로, 이메일, tailnet 호스트명, RFC 6598 주소, 개인 키·토큰 형식을 검사하고, 리포 **밖**의 금지어 목록(`~/.config/security-checker/denylist.txt` 또는 `SECURITY_CHECKER_DENYLIST`)을 함께 씁니다. 목록이 없으면 종료 코드 2로 멈춥니다. 금지어 적중은 규칙 번호만 출력합니다.
- `scripts/hooks/pre-commit`: 스테이징된 내용에 `leak_check.py --staged`를 돌리고, gitleaks가 있으면 함께 돌립니다.
- `.gitleaks.toml`: 기본 규칙 + 홈 경로, tailnet, RFC 6598 규칙. gitleaks는 따로 설치합니다.
- CI(`ci.yml`)는 `LEAK_DENYLIST` 저장소 시크릿이 있으면 그것으로, 없으면 기본 규칙으로 검사합니다.

## CI

- `ci.yml`: 단위 테스트, 피드 스키마 검증, 유출 검사, gitleaks(버전 고정 `go install`).
- `daily-collect.yml`: 매일 1회 수집 → 검증 → 유출 검사 → 릴리스 노트 미리보기(Job Summary) → `feed/` 커밋. 권한은 `contents: write`만.
- `release-prep.yml`: 수동 실행. 자산 빌드 → `actions/attest` → 아티팩트 업로드. 권한은 `contents: read`, `id-token: write`, `attestations: write`. 태그와 릴리스는 만들지 않습니다.
- 모든 액션은 커밋 SHA로 고정하고, 워크플로 기본 권한은 `{}`입니다.

## 테스트

```sh
python3 -m unittest discover -s tests -v
```

## 삭제 요청·문의

잘못된 항목, 철회 반영, 삭제 요청은 GitHub 이슈로 받습니다. 보안 문제는 [SECURITY.md](SECURITY.md)를 보세요.

## 라이선스

코드는 MIT([LICENSE](LICENSE))입니다. 피드 데이터는 원본별 라이선스를 따르며 [NOTICE.md](NOTICE.md)에 적었습니다.
