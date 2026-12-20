# vuln-scanner-api: v1 design and build plan

This is the source of truth for the v1 design. It shows the approved design, including the
changes approved during the build (listed with dates in the [change log](#change-log)).
Read it before starting a build step, and update it in the same PR when the design changes.

## Context

A FastAPI service that takes a dependency manifest (requirements.txt, package.json or
package-lock.json v2/v3), finds known vulnerabilities through OSV.dev, scores them from CVSS
vectors, saves the scan and returns a per-package report. It uses a layered layout
(routers → services → repositories / clients), SQLAlchemy 2.0 async + PostgreSQL 16, Alembic,
Docker Compose, pytest and GitHub Actions. Tests never touch the network.

Default decisions:
- **Scans run synchronously** inside the POST request. They are still saved with a `status`,
  so a background worker can be added later without changing the schema.
- **Unverifiable dependencies are never sent to OSV.** They appear in the report with a reason
  and no findings. Nothing is guessed.
- **The OSV detail cache lives in Postgres** (it survives restarts and is shared between
  replicas). It is checked against the `modified` timestamp that querybatch returns, so it
  can't go stale.
- **Never under-report.** A finding whose details can't be fetched is kept with severity
  UNKNOWN.
- Tooling: `uv` + `pyproject.toml`, ruff, mypy (strict), Python 3.12.

## Build order and status

| Step | Scope | Status |
|---|---|---|
| 1 | Scaffolding: pyproject, config, app factory, DB session, Alembic, Compose, CI, devcontainer | Merged (PR #1) |
| 2 | Parsers + registry + unit tests | Merged (PR #2) |
| 3 | OSV client (retry, pagination, deadline) + respx tests + real OSV fixtures | PR #3 |
| 4 | Severity + fixed-version extraction + tests (synthetic fixtures for CVSS v2 and `affected[].severity`) | |
| 5 | Models + migration 0001 + repositories | |
| 6 | Services (OsvService, ScanService) + routers + integration tests | |
| 7 | Dockerfile hardening, README usage | |

Each step gets its own branch from an up-to-date `main` and its own PR.

## Request flow

```
POST /api/v1/scans (multipart: file, optional format=)
 └─ api/v1/scans.py              size check (413) → ScanService.create_scan()
     └─ services/scan_service.py
         1. parsers.default_registry.parse(content, filename, format_name)
              decode (UTF-8 / UTF-16 with BOM) → detect → parse → dedupe
              → ParsedManifest (pinned | unverifiable deps, warnings)
         2. more than MAX_DEPENDENCIES_PER_SCAN after dedupe → 413
         3. OsvService.find_vulns(pinned deps), one shared Deadline (OSV_TOTAL_TIMEOUT)
              a. OsvClient.query_batch: chunks of ≤1000; queries with next_page_token
                 are re-sent with page_token until no tokens remain
              b. for each (vuln_id, modified): cache hit if cached.modified >= modified,
                 else OsvClient.get_vulns (bounded concurrency) → upsert into cache
              c. IDs whose details return 404 → finding with severity UNKNOWN,
                 "details unavailable" (kept, never dropped)
              d. withdrawn advisories skipped (cached, never reported)
         4. severity.score(vuln, package) + fixed_versions.extract(vuln, package)
         5. per package: dedupe findings by alias group
         6. ScanRepository.save(scan, deps, findings, summary)
         7. → ScanReport
GET /api/v1/scans/{id} → ScanRepository.get_with_findings() → ScanReport (404 if missing)
```

OSV failure (retries exhausted, deadline passed, bad response) → `UpstreamUnavailableError`
→ 502, and the scan is saved with status `failed`.

## Folder structure

```
vuln-scanner-api/
├── CLAUDE.md                      # working rules and commands
├── docs/PLAN.md                   # this file
├── app/
│   ├── __init__.py                # __version__ from package metadata
│   ├── main.py                    # app factory, lifespan (httpx client + DB engine), routers
│   ├── core/
│   │   ├── config.py              # pydantic-settings: all URLs, timeouts, limits
│   │   ├── errors.py              # domain exceptions → problem+json (the only HTTP mapping)
│   │   ├── logging.py
│   │   └── types.py               # JsonObject (documented use of Any for open-schema JSON)
│   ├── api/
│   │   ├── deps.py                # settings, session, http client (+ services in step 6)
│   │   └── v1/
│   │       ├── router.py
│   │       └── scans.py           # POST /scans, GET /scans/{id}           (step 6)
│   ├── schemas/scan.py            # ScanReport, PackageReport, FindingOut   (step 6)
│   ├── services/
│   │   ├── severity.py            # CVSS v4/v3.x/v2 → score + rating        (step 4)
│   │   ├── fixed_versions.py      # fixed / last_affected from affected[]   (step 4)
│   │   ├── osv_service.py         # cache, withdrawn, 404 handling          (step 6)
│   │   └── scan_service.py        # orchestration                           (step 6)
│   ├── parsers/
│   │   ├── base.py                # ManifestParser, ParsedDependency, decode, dedupe
│   │   ├── registry.py            # ParserRegistry, detection, default_registry
│   │   ├── npm.py                 # npm version helpers
│   │   ├── requirements_txt.py    # PyPI
│   │   ├── package_json.py        # npm manifest (ranges ⇒ mostly unverifiable)
│   │   └── package_lock_json.py   # npm lockfile v2 / v3
│   ├── clients/
│   │   ├── osv.py                 # OsvClient: query_batch, get_vuln, get_vulns
│   │   └── retry.py               # backoff + jitter, Retry-After, Deadline
│   ├── repositories/              # scan_repository, vuln_cache_repository   (step 5)
│   └── db/
│       ├── base.py                # DeclarativeBase, naming convention
│       ├── session.py             # async engine + sessionmaker
│       └── models/                # Scan, ScanDependency, Finding, OsvVulnerability (step 5)
├── alembic/                       # async env.py; versions/0001_initial.py (step 5)
├── scripts/refresh_osv_fixtures.py  # manual, one-off; never run by tests or CI
├── tests/
│   ├── conftest.py                # app/client fixtures, autouse respx (assert_all_mocked)
│   ├── osv_fixtures.py            # read-only fixture loaders
│   ├── fixtures/
│   │   ├── manifests/             # requirements.txt, package.json, lock v3, lock v1 (rejected)
│   │   └── osv/
│   │       ├── README.md          # source, fetch date, CC-BY 4.0 attribution, synthetic files
│   │       ├── querybatch/        # real_request/real_response + synthetic pagination pages
│   │       └── vulns/{ID}.json    # 16 real GHSA/PYSEC records
│   ├── unit/
│   │   ├── parsers/               # per-parser + registry + base tests
│   │   ├── clients/               # retry + OSV client tests
│   │   └── test_*.py              # app, fixtures consistency, (step 4) severity, fixes
│   └── integration/               # scans API + migrations against Postgres (steps 5–6)
├── Dockerfile                     # multi-stage, uv, non-root
├── docker-compose.yml             # api + postgres:16 (healthcheck); migrate on start
├── .devcontainer/devcontainer.json  # Python 3.12, uv, docker-in-docker, Claude Code extension
├── .github/workflows/ci.yml       # ruff, format, mypy, migrations round-trip, pytest, docker build
├── pyproject.toml / uv.lock / alembic.ini / .env.example
```

## Parsers (built in step 2)

```
Ecosystem = PyPI | npm            PinStatus = pinned | unverifiable
ParsedDependency(name, normalized_name, ecosystem, version | None, raw_spec,
                 pin_status, unverifiable_reason | None, is_dev, source)
    version is set if and only if pinned; unverifiable_reason if and only if not.
    dedupe_key = (normalized_name, version), the same as the DB unique key.
ParsedManifest(format_name, ecosystem, dependencies, warnings)

class ManifestParser(Protocol):
    format_name: str
    ecosystem: Ecosystem
    filename_patterns: tuple[str, ...]      # fnmatch on the lower-cased basename
    def sniff(text) -> bool                 # content detection (JSON formats only)
    def parse(text) -> ParsedManifest
```

- **Adding a format:** one new module plus one line in `build_default_registry()`.
- **`ParserRegistry.parse(content, filename=, format_name=)`:**
  - decodes UTF-8 (BOM optional) or UTF-16 with a BOM; anything else is 422
  - detects the format by filename, then by content; an explicit `format` overrides both
  - parses, then deduplicates
- **Deduplication:** the key is `(normalized_name, version)`, with empty versions equal. The
  first occurrence is kept, except that a package that is a runtime dependency anywhere keeps
  `is_dev=False`.
- **Errors:** parsers raise `UnsupportedFormatError` (415) and `ManifestParseError` (422).

**What counts as pinned:**
- **requirements.txt:** exactly one non-wildcard `==` / `===` specifier.
  - Unverifiable: ranges, `==1.*`, bare names, `name @ url`, URL / path / `-e` with `#egg=`.
  - Skipped with a warning: `-r` / `-c` includes, and nameless URL or `-e` lines.
  - Handled: comments, continuations, per-line options, markers. Names normalized per PEP 503.
- **package.json:** an exact semver. `v1.2.3`, `=1.2.3` and `=v1.2.3` all become `1.2.3`.
  - Unverifiable: ranges, partial versions, `*`, dist-tags, git / github / file / workspace /
    `npm:` and other non-registry specs.
  - Sections read: `dependencies`, `optionalDependencies` and `peerDependencies` (runtime), and
    `devDependencies` (dev).
- **package-lock.json v2/v3:** registry entries in the `packages` map.
  - Name: the entry's `name` field wins over the `node_modules/` path segment (aliased
    installs), but only for entries under `node_modules/`.
  - Skipped: the root `""`, `link: true` entries and workspace folders.
  - `devOptional` counts as runtime.
  - Unverifiable: `git+` / `file:` resolved sources and non-semver versions.
  - **lockfileVersion 1 is rejected with 422** ("regenerate with npm 7 or newer").
- npm names stay exactly as written (OSV is case-sensitive for npm).

## OSV client (built in step 3)

- **Shared client:** one `httpx.AsyncClient` from the lifespan. Timeouts: connect 5, read 20,
  write 10, pool 5 seconds.
- **User-Agent:** `vuln-scanner-api/<version> (OSV dependency scanner; httpx/<version>)` on
  every request, configurable with `OSV_USER_AGENT`.
- **`query_batch(queries)`** returns the vulns per query, in order, across all pages.
  - Chunked at `OSV_BATCH_SIZE` (≤1000).
  - Only queries with a `next_page_token` are re-sent, and follow-up rounds are chunked too.
  - Pages are merged per query, with repeated IDs dropped.
  - Guards: the result count must match the query count; a repeated token is an error; so is
    still paginating after `OSV_MAX_PAGES` (50) rounds.
- **`get_vuln(id)`** returns the raw record, or `None` on 404.
- **`get_vulns(ids)`** has at most `OSV_DETAIL_CONCURRENCY` (10) requests in flight. It returns
  `VulnDetails(records, missing)`, where `missing` holds the IDs that returned 404.
- **Retries:**
  - Retried: 429, 500, 502, 503, 504, timeouts, network and protocol errors.
  - Backoff with full jitter: `random(0, min(OSV_BACKOFF_MAX, OSV_BACKOFF_BASE·2^attempt))`,
    up to `OSV_MAX_RETRIES` (3) retries.
  - `Retry-After` (seconds or HTTP-date) replaces the backoff, up to `OSV_RETRY_AFTER_MAX`
    (30s). A longer request fails immediately.
  - Other 4xx responses are not retried.
- **Deadline:** `OSV_TOTAL_TIMEOUT` (60s) covers each call across all its retries, chunks and
  pages.
  - An in-flight request is cancelled when it expires.
  - A retry wait that would pass it fails immediately.
  - Step 6 passes one `Deadline` to both calls of a scan.
- **Failure:** `UpstreamUnavailableError` (502) with the status or exception type only. OSV's
  response body is never passed on.

## Severity, fixes and findings (steps 4 and 6)

- **Severity source order** for a finding on package P:
  1. the `affected[].severity` of the `affected[]` entry matching P's ecosystem and normalized
     name (CVSS v4 → v3 → v2)
  2. the top-level `severity[]` (v4 → v3 → v2)
  3. `database_specific.severity`, a GHSA label (`severity_source="advisory_label"`)
  4. otherwise UNKNOWN

  Vectors are scored with `cvss.CVSS4` / `CVSS3` / `CVSS2`. The v2 rating comes from the NVD
  score bands. A vector that won't parse is logged and the next source is tried.
- **Fixed versions:** every `ranges[].events[].fixed` from the matching `affected[]` entries,
  with `last_affected` stored separately. They are deduplicated and sorted by ecosystem
  semantics (`packaging.version` for PyPI, `semver` for npm, otherwise string order).
- **Withdrawn advisories** (`withdrawn` set) are skipped. They stay in the cache but are never
  reported.
- **Details unavailable:** when an ID from querybatch returns 404, it is kept as a finding with
  severity UNKNOWN, summary "details unavailable", `severity_source="unavailable"` and no
  fixed versions. It counts under `unknown` in the summary.
- **Alias-group deduplication**, per package:
  - IDs that share an alias (union of `id` + `aliases`, merged transitively) form one group.
  - One finding is kept per group: the highest severity, then GHSA, then PYSEC, then the
    lowest id. The other IDs go into its `aliases`.
  - Summary counts are computed after deduplication.
- **Reproducibility:** severity and fixes are copied onto each finding, so a past report stays
  the same after the advisory changes.

## Data model (PostgreSQL 16, step 5)

**scans**
| column | type | notes |
|---|---|---|
| id | UUID PK | default uuid4 |
| filename | text | original upload name |
| format | text | parser format key |
| ecosystem | text | PyPI / npm |
| status | enum `scan_status` | pending, completed, failed |
| error | text null | failure reason |
| content_sha256 | char(64) | traceability / future dedupe |
| total_packages, vulnerable_packages, unverifiable_packages | int | summary |
| critical_count, high_count, medium_count, low_count, unknown_count | int | summary, after alias dedupe |
| created_at, completed_at | timestamptz | |

**scan_dependencies**
| column | type | notes |
|---|---|---|
| id | bigint PK | |
| scan_id | UUID FK → scans ON DELETE CASCADE | index |
| name / normalized_name | text | |
| version | text null | null if and only if unverifiable |
| raw_spec | text | e.g. `requests>=2.0`, `^4.17.0` |
| pin_status | enum `pin_status` | pinned, unverifiable |
| unverifiable_reason | text null | e.g. "version range >=2.0" |
| is_dev | bool | |
| | | UNIQUE NULLS NOT DISTINCT (scan_id, normalized_name, version) |

**findings**
| column | type | notes |
|---|---|---|
| id | bigint PK | |
| scan_dependency_id | bigint FK → scan_dependencies ON DELETE CASCADE | index |
| vuln_id | text | the kept ID of the alias group. **Not a foreign key**: findings whose details returned 404 have no cached record |
| aliases | text[] | other IDs in the group plus CVE etc., as of scan time |
| summary | text | "details unavailable" for 404s |
| severity | enum `severity` | critical, high, medium, low, none, unknown |
| cvss_score | numeric(3,1) null | |
| cvss_vector | text null | |
| cvss_version | text null | "4.0" / "3.1" / "3.0" / "2.0" |
| severity_source | text | cvss / advisory_label / none / unavailable |
| fixed_versions | text[] | |
| last_affected | text[] | |
| | | UNIQUE (scan_dependency_id, vuln_id) |

**osv_vulnerabilities** (detail cache)
| column | type | notes |
|---|---|---|
| id | text PK | OSV id |
| modified | timestamptz | from OSV; compared with querybatch `modified` |
| withdrawn | timestamptz null | copied from the record for filtering |
| data | JSONB | full OSV record |
| fetched_at | timestamptz | |

Relationships: Scan 1–N ScanDependency 1–N Finding. Findings reference cache rows by ID only.

## API shape (report, step 6)

```
ScanReport { id, status, filename, format, ecosystem, created_at, completed_at, warnings,
  summary: { total_packages, vulnerable_packages, unverifiable_packages,
             findings_by_severity: {critical, high, medium, low, unknown} },
  packages: [ { name, version, raw_spec, pin_status, unverifiable_reason, is_dev,
                findings: [ { id, aliases, summary, severity, severity_source,
                              cvss_score, cvss_vector, cvss_version,
                              fixed_versions, last_affected, url } ] } ] }
```

| Status | When |
|---|---|
| 413 | upload over `MAX_UPLOAD_BYTES`, or more than `MAX_DEPENDENCIES_PER_SCAN` (5000) dependencies after dedupe |
| 415 | unknown format, or a `format` the registry doesn't know |
| 422 | malformed content, an undecodable file, or package-lock v1 |
| 404 | unknown scan id |
| 502 | OSV unavailable, or the overall deadline passed |

All errors are `application/problem+json`.

## Test fixtures

- **Real OSV data** in `tests/fixtures/osv/`: 16 GHSA/PYSEC records and one querybatch
  capture, fetched once on 2026-12-20 by `scripts/refresh_osv_fixtures.py`.
  - These are frozen snapshots that tests never refetch.
  - The README records the source, fetch date and CC-BY 4.0 attribution. OSV has no single
    license; each record keeps its source's license, which is why only GHSA and PYSEC IDs are
    allowed.
- **Synthetic fixtures** must be listed in that README with what was changed. Pagination pages
  are hand-written already. Step 4 needs synthetic records for CVSS v2 vectors and
  `affected[].severity`, because neither appears in any GHSA/PYSEC record in OSV's PyPI or npm
  exports (checked 2026-12-20).

## Verification

- `uv run pytest`: unit tests always. Integration tests against Postgres from step 5 (Compose
  locally, a service container in CI). The autouse respx fixture fails any request that isn't
  mocked.
- Key cases:
  - a paginated querybatch merges its pages
  - a cache hit skips the GET, and a stale `modified` triggers a refetch
  - 503 → 200 retry succeeds
  - retries exhausted or the deadline passed → 502, with the scan saved as `failed`
  - a 404 detail lookup → an UNKNOWN finding is kept
  - a withdrawn advisory is not reported
  - a GHSA/PYSEC pair is counted once
  - severity cases: `affected[].severity` preferred, v4-only, v2-only, the GHSA-label fallback
  - ranged dependencies are unverifiable and never sent to OSV
  - lockfile v2/v3 accepted, v1 → 422
  - more than 5000 dependencies → 413
- `alembic upgrade head && alembic downgrade base` runs in CI.
- Manual: `docker compose up`, then
  `curl -F file=@tests/fixtures/manifests/requirements.txt localhost:8000/api/v1/scans`, then
  GET the returned id. This one calls the real OSV.

## Change log

**2026-12-20: changes approved with the plan**
1. Findings are deduplicated per package by alias group, so GHSA/PYSEC duplicates aren't
   counted twice.
2. The matching package's `affected[].severity` is preferred over the top-level `severity[]`.
3. Advisories with `withdrawn` set are excluded.
4. `.devcontainer/devcontainer.json`: Python 3.12, uv, docker-in-docker, Claude Code extension.
5. `MAX_DEPENDENCIES_PER_SCAN` (default 5000); more returns 413.
6. The `scan_dependencies` unique key uses `NULLS NOT DISTINCT`.
7. package-lock v1 is not supported.

**2026-12-20: step 2 review changes**
npm `v1.2.3` / `=1.2.3` normalized to `1.2.3`; lockfile `name` field wins over the path; runtime
wins over dev when deduplicating; the dedupe key matches the DB key; parsers raise domain
exceptions; UTF-16 files with a BOM are decoded.

**2026-12-20: step 3 additions**
- `get_vulns` reports 404 IDs in `VulnDetails.missing`. Step 6 keeps them as UNKNOWN findings
  ("details unavailable") and never drops them.
- `OSV_TOTAL_TIMEOUT` (60s): one overall deadline across retries, chunks and pages, which can
  be shared across calls. When it passes: 502.
- A descriptive, configurable User-Agent on OSV requests.
- Real OSV fixtures fetched once, with a README covering source, date and license. Tests never
  refetch.

**2026-12-20: consequences found while updating this plan**
- `findings.vuln_id` is no longer a foreign key to `osv_vulnerabilities`, because 404 findings
  have no cached record.
- `severity_source` gains the value `unavailable`.
- `osv_vulnerabilities.withdrawn` is copied out of the JSON for filtering.
