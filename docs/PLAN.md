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
  replicas). A cached record is used only if its `modified` is at least the one that querybatch
  returns and not in the future. A change that OSV makes without a newer `modified` isn't noticed.
- **Never under-report.** A finding whose details can't be fetched is kept with severity
  UNKNOWN.
- Tooling: `uv` + `pyproject.toml`, ruff, mypy (strict), Python 3.12.

## Build order and status

| Step | Scope | Status |
|---|---|---|
| 1 | Scaffolding: pyproject, config, app factory, DB session, Alembic, Compose, CI, devcontainer | Merged (PR #1) |
| 2 | Parsers + registry + unit tests | Merged (PR #2) |
| 3 | OSV client (retry, pagination, deadline) + respx tests + real OSV fixtures | Merged (PR #3) |
| 4 | Severity + fixed-version extraction (incl. recommended fix) + tests (synthetic fixtures for CVSS v2 and `affected[].severity`) | Merged (PR #4) |
| 5 | Models + migration 0001 + repositories (incl. `findings.vuln_id` index, `scans.warnings`) + Postgres integration tests | Merged (PR #5) |
| 6 | Services (OsvService, ScanService) + routers + migration 0002 (`none_count`) + end-to-end tests | Merged (PR #6) |
| 7 | Body byte counting for chunked uploads, package-level `recommended_version` / `major_upgrade` / `unresolved_findings`, npm 0.x caret rule, Dockerfile + Compose hardening, CI smoke test, Dependabot, README | Merged (PR #7) |

Each step gets its own branch from an up-to-date `main` and its own PR.

## v1.1+ roadmap

v1 (steps 1–7) is merged. Each milestone below is its own PR (or a short series of PRs where
noted), on its own branch from an up-to-date `main`, and gets a plan approved before any code.
A milestone's detailed design is added to this file in that milestone's PR.

| # | Milestone | Scope | Status |
|---|---|---|---|
| 1 | v1.0.0 release | `CHANGELOG.md` (Keep a Changelog); a single version source (`pyproject.toml`) with a check that the tag matches it; a `v*` tag workflow that builds and pushes the image to GHCR with provenance and SBOM, signs it keyless with cosign, and creates a GitHub release from the changelog; least-privilege permissions per job | Merged (PR #13). 1.0.0rc1 was released on 2026-12-22 and 1.0.0rc2 on 2026-12-26, both verified. 1.0.0 is prepared: it is tagged once its release PR is merged |
| 2 | Security CI | ruff `S` rules, hadolint, Trivy image scan (SARIF upload; fails only on fixable HIGH/CRITICAL), coverage gate just below current coverage, OpenSSF Scorecard (weekly + README badge), every action pinned by SHA, default `permissions: contents: read`, PR concurrency with cancel-in-progress. A separate weekly workflow scans our own dependencies (`uv export` → scan) and runs a live-OSV canary (known PyYAML and Django findings); PR CI stays network-free | Merged (PR #14; uv pin PR #16) |
| 3 | Review round | Code and security review in a fresh session; `docs/THREAT_MODEL.md`; `SECURITY.md` pointing to GitHub private vulnerability reporting; each fix as its own PR (with a test, per the bug-fix rule); Hypothesis property tests for the parsers against hostile manifests | Done, and released in 1.0.0rc2: the fixes, the property tests, and the accuracy of docs and config (PRs #18–#35 and #37–#41), then [THREAT_MODEL.md](THREAT_MODEL.md) and [SECURITY.md](../SECURITY.md) (PR #42), then the fixes of a last review (PRs #43 and #44). What was left for later is in the list below |
| 4 | Engine + CLI + Action | (a) Extract the scan engine from the API as a pure refactor: no behaviour change, existing tests pass unchanged. (b) Then a Typer CLI and a GitHub Action with `--fail-on <severity>` and SARIF output | Planned |
| 5 | Range-verified `recommended_version` | Recommend a version only after checking it against every affected range of every finding for the package, not only the fixed events | Planned |
| 6 | More lockfiles | `uv.lock` and `poetry.lock` parsers | Planned |

**After 1.0.0.** Known, documented where users are affected, and each fixed in its own PR:
- F12: a scan stays `pending` if the server stops.
- F19: the weekly self-scan passes on an empty report.
- `pkg@//TOKEN@host` shows the token.
- From the review before 1.0.0rc2, with its numbers:
  - 2: `recommended_fix` can be a version that another range or another copy of the advisory still affects
    (belongs to milestone 5).
  - 5: a failing outbound proxy (`httpx.ProxyError`) gives a 500 instead of a retry and a 502.
  - 7: "details unavailable" is shown although a readable copy of the advisory was fetched.
  - 8: the scan fails if the cache write can't open a database connection (`OSError`).
  - 9: an empty package name in `package.json` is accepted and sent to OSV.
  - 10: `TOKEN@host/path` without a scheme shows the token. So do the local paths `./TOKEN@host/repo#egg=a`
    and `org/TOKEN@host/a.zip#egg=a` in `requirements.txt`.
  - 12: a `Retry-After` header with a character such as `²` gives a 500.
- A Git URL in `package.json`, such as `git+https://…`, gets the cut-off label "non-registry source (git+)".
  `package-lock.json` shows the whole scheme.
- An image built from a clone made with umask 027 or 077 can't start: `COPY` in the Dockerfile keeps the
  file modes, so uid 10001 can't read the code. The README has a workaround. Published images aren't affected.
- A warning if `OSV_BASE_URL` is `http://`.
- A separate database role with fewer rights for the API.

Later, not yet planned: authentication and rate limiting; background scans (the `status`
column already allows it); observability; a demo deployment; scan diff (what changed
between two scans); CycloneDX input and/or output; PostgreSQL 18 upgrade (below).

**PostgreSQL 18 upgrade (later).** v1 stays on PostgreSQL 16 (supported until November
2028); Dependabot ignores postgres major updates. When the upgrade is planned:
- **Data path:** from 18 the official image keeps data under `/var/lib/postgresql/<major>/…`
  and refuses to start if data is mounted at the old `/var/lib/postgresql/data`
  (docker-library/postgres#1259). The Compose volume must move to `/var/lib/postgresql`.
- **Existing data doesn't migrate itself:** a 16 data directory can't be opened by 18.
  Local volumes need `pg_dump` / restore (simplest for dev data) or `pg_upgrade` (needs
  both versions); document the steps, or tell users to recreate the volume (`docker
  compose down -v`) since scans are reproducible from the manifests.
- **Everything in one PR:** the Compose image and volume path, the CI database (it uses the
  Compose `db` service, so it follows automatically), the Dependabot ignore rule, and
  "PostgreSQL 16" in CLAUDE.md, README and this file.
- **Verify:** migrations round trip and `alembic check` on 18, full integration suite,
  Compose smoke test, and a dump/restore of a 16 volume with a stored scan that GET
  still returns byte-identical.

Approved for use in the roadmap (2026-12-21): GHCR, cosign keyless signing, OpenSSF
Scorecard, Typer (milestone 4), Hypothesis (dev dependency). Not yet approved:
`prometheus-client`, any demo host.

## Request flow

```
POST /api/v1/scans (multipart: file, optional format=)
 ├─ api/middleware.py             limit = MAX_UPLOAD_BYTES + MULTIPART_OVERHEAD_BYTES
 │                                Content-Length > limit → 413 before the body is read;
 │                                otherwise bytes are counted as they arrive (chunked
 │                                uploads too) and reading stops at the limit → 413
 ├─ FastAPI receives the form     files over 1 MiB are spooled to /tmp; storage full → 503
 └─ api/v1/scans.py               file > MAX_UPLOAD_BYTES (within the multipart allowance) → 413;
     │                            every file of the form is closed before parsing
     └─ services/scan_service.py  ScanService.create_scan()
         1. parsers.default_registry.parse(content, filename, format_name)
              decode (UTF-8 / UTF-16 with BOM) → detect → parse → dedupe
              → ParsedManifest (pinned | unverifiable deps, warnings)       415 / 422
              in a worker thread; stops at MAX_MANIFEST_ENTRIES (413) and at a line over
              MAX_REQUIREMENT_LINE_LENGTH (422)
         2. more than MAX_DEPENDENCIES_PER_SCAN after dedupe (all deps) → 413
            (steps 1–2 save nothing and call no OSV)
         3. tx A: insert scan `pending` + dependencies; commit
         4. OsvService.find_vulns(pinned deps), one shared Deadline (OSV_TOTAL_TIMEOUT);
            no transaction is held while waiting on OSV
              a. OsvClient.query_batch (normalized names; PyPI versions without their
                 local part): chunks of ≤1000; queries with next_page_token are re-sent
                 with page_token until none remain; stops at more than 3 *
                 MAX_FINDINGS_PER_SCAN matches → 413, scan failed
              b. cache read, 250 ids at a time (own short tx each): hit if modified <=
                 cached.modified <= now (one app clock value per scan) and the id matches. The others are fetched 250 at a time:
                 OsvClient.get_vulns (bounded concurrency) → upsert (own short tx; a record the
                 database refuses, or dated in the future, is skipped; if the write fails, a warning is logged, the scan
                 goes on and caches no more). After each chunk only osv_record.report_record()
                 of its records is kept
              c. IDs whose details return 404 or can't be read → unavailable (kept, never
                 dropped); the unreadable ones are listed in a warning
              d. withdrawn advisories removed (cached, never reported; listed in a warning);
                 ones with an invalid `withdrawn` are kept (not cached; listed in a warning)
         5. services/findings.py, per package, in a worker thread; more than
            MAX_FINDINGS_PER_SCAN findings → 413, scan failed:
              severity.score + fixed_versions.extract (fix unknown + warning when no
              affected[] entry names the package) → dedupe by alias group, merging
              the group's fix data (fixed_versions.merge) → summary counts
         6. tx B: findings + counts + warnings; ScanRepository.complete() sets
            `completed` / completed_at and re-reads the scan
         7. → ScanReport built from the re-read rows (services/report.py), in a worker thread,
            before tx B commits
GET /api/v1/scans/{id} → ScanRepository.get_with_findings() → ScanReport (404 if missing)
    built only from stored rows (incl. scans.warnings), so it equals the POST response
```

Any failure after tx A marks the scan `failed` in a new transaction
(`ScanRepository.mark_failed`):
- OSV failure (retries exhausted, deadline passed, unreadable batch response) → `UpstreamUnavailableError`
  → 502; the error column holds its (sanitized) detail.
- Too many findings or matches → `TooManyFindingsError` → 413; the error column holds its detail.
- Any other exception → 500 `ScanFailedError`; error "internal error" (the traceback is only
  logged, with error types but no messages).
- Cancellation of the request task (`asyncio.CancelledError`) → error "cancelled", written
  under `asyncio.shield` so a second cancellation can't interrupt it; then re-raised.

What that means in practice (F12, to be fixed after 1.0.0):
- **The client disconnects:** nothing is cancelled. The scan runs on and is saved as `completed`
  (or `failed`), but the client never got its id.
- **The server stops:** uvicorn waits up to 20 s for running requests
  (`--timeout-graceful-shutdown`), and a scan that finishes in that time is saved as usual. Then
  uvicorn cancels the rest, but the process exits before "cancelled" is saved. Such a scan
  stays `pending` with no error, and so does any scan when the process is killed. A `pending` report has
  no summary, so it can't be read as clean.

Error responses for a failed scan carry `scan_id`, so the client can GET it.

## Folder structure

```
vuln-scanner-api/
├── CLAUDE.md                      # working rules and commands
├── SECURITY.md                    # how to report a vulnerability, scope (milestone 3)
├── docs/PLAN.md                   # this file
├── docs/THREAT_MODEL.md           # threats, protections with proof, open risks (milestone 3)
├── app/
│   ├── __init__.py                # __version__ from package metadata
│   ├── main.py                    # app factory, lifespan (httpx client + DB engine), routers
│   ├── core/
│   │   ├── config.py              # pydantic-settings: all URLs, timeouts, limits
│   │   ├── errors.py              # domain exceptions → problem+json (the only HTTP mapping)
│   │   ├── advisory.py            # timestamps and the one check of `withdrawn` (milestone 3)
│   │   ├── limits.py              # ParseLimits, longest advisory id (milestone 3)
│   │   ├── logging.py
│   │   ├── redact.py              # removes credentials from URLs (milestone 3)
│   │   ├── text.py                # storable text, shortening echoed input (milestone 3)
│   │   ├── warnings.py            # WarningList: the capped scan warnings (milestone 3)
│   │   └── types.py               # JsonObject (documented Any for open-schema JSON); Severity, SeveritySource
│   ├── api/
│   │   ├── deps.py                # settings, sessionmaker, lifespan http client, ScanService
│   │   ├── middleware.py          # body size limit: Content-Length + byte counting (steps 6, 7)
│   │   └── v1/
│   │       ├── router.py
│   │       └── scans.py           # POST /scans, GET /scans/{id}           (step 6)
│   ├── schemas/scan.py            # ScanReport, PackageReport, FindingOut   (step 6)
│   ├── services/
│   │   ├── osv_record.py          # matching affected[] entry, name normalization (step 4),
│   │   │                          # report_record: the fields kept during a scan (milestone 3)
│   │   ├── severity.py            # CVSS v4/v3.x/v2 → score + rating        (step 4)
│   │   ├── fixed_versions.py      # fixed / last_affected / recommended fix (step 4)
│   │   ├── osv_service.py         # chunks, cache, withdrawn, 404 handling  (step 6)
│   │   ├── findings.py            # candidates, alias dedupe + fix merge, summary (step 6)
│   │   ├── report.py              # ORM Scan → ScanReport; package-level fix fields (steps 6, 7)
│   │   └── scan_service.py        # orchestration, transactions, failures   (step 6)
│   ├── parsers/
│   │   ├── base.py                # ManifestParser, ParsedDependency, decode, dedupe
│   │   ├── registry.py            # ParserRegistry, detection, default_registry
│   │   ├── npm.py                 # npm version helpers
│   │   ├── npm_resolved.py        # checks on lockfile `resolved` URLs (milestone 3)
│   │   ├── npm_workspaces.py      # which linked folders are the project's own (milestone 3)
│   │   ├── requirements_txt.py    # PyPI
│   │   ├── pip_options.py         # options on requirements.txt lines (milestone 3)
│   │   ├── package_json.py        # npm manifest (ranges ⇒ mostly unverifiable)
│   │   └── package_lock_json.py   # npm lockfile v2 / v3
│   ├── clients/
│   │   ├── osv.py                 # OsvClient: query_batch, get_vuln, get_vulns
│   │   ├── responses.py           # size-limited reading, storable JSON (milestone 3)
│   │   └── retry.py               # backoff + jitter, Retry-After, Deadline
│   ├── repositories/              # scan_repository, vuln_cache_repository; never commit (step 5)
│   └── db/
│       ├── base.py                # DeclarativeBase, naming convention, pg_enum()
│       ├── session.py             # async engine (no values in errors) + sessionmaker
│       └── models/                # Scan, ScanDependency, Finding, OsvVulnerability (step 5)
├── alembic/                       # async env.py; versions/0001_initial.py (step 5),
│                                  # 0002_scan_none_count.py (step 6)
├── scripts/refresh_osv_fixtures.py  # manual, one-off; never run by tests or CI
├── tests/
│   ├── conftest.py                # app/client fixtures, autouse respx (assert_all_mocked)
│   ├── osv_fixtures.py            # read-only fixture loaders
│   ├── strategies/                # Hypothesis: realistic manifests with known contents, hostile
│   │                              # uploads (milestone 3)
│   ├── fixtures/
│   │   ├── manifests/             # requirements.txt, package.json, lock v3, lock v1 (rejected)
│   │   └── osv/
│   │       ├── README.md          # source, fetch date, CC-BY 4.0 attribution, synthetic files
│   │       ├── querybatch/        # real_request/real_response + synthetic pagination pages
│   │       ├── vulns/{ID}.json    # 16 real GHSA/PYSEC records
│   │       └── synthetic/SYNTH-*.json  # 5 hand-written records (step 4)
│   ├── unit/
│   │   ├── parsers/               # per-parser + registry + base tests
│   │   ├── clients/               # retry + OSV client tests
│   │   └── test_*.py              # app, fixtures consistency, (step 4) severity, fixes,
│   │                              # (step 7) middleware
│   └── integration/               # conftest (test DB), factories, migrations, models,
│                                  # repositories (step 5); osv_mock (fake OSV from the
│                                  # frozen fixtures), scans API, scan/OSV services (step 6)
├── Dockerfile                     # multi-stage, uv, digest-pinned bases, non-root, read-only code,
│                                  # HEALTHCHECK (step 7)
├── docker-compose.yml             # db + one-shot migrate + api (read-only rootfs, no caps,
│                                  # no-new-privileges, init); host-only ports (step 7)
├── .devcontainer/devcontainer.json  # Python 3.12, uv, docker-in-docker, Claude Code extension
├── .github/workflows/ci.yml       # ruff, format, mypy, migrations round-trip, pytest,
│                                  # Compose smoke test (step 7)
├── .github/workflows/release.yml  # v* tag → GHCR image, provenance + SBOM, cosign, GitHub
│                                  # release; manual run = dry run (milestone 1)
├── .github/dependabot.yml         # weekly: docker, docker-compose, github-actions, uv (step 7)
├── scripts/release_check.py       # version / changelog / tag checks (milestone 1)
├── scripts/live_check.py          # weekly self-scan + live-OSV canary (milestone 2)
├── scripts/check_uv_pin.py        # Dockerfile uv image == every setup-uv version (CI)
├── scripts/check_build_pins.py    # build backend, images, BuildKit, SBOM generator pinned (CI)
├── scripts/publish_tags.py        # adds the image tags to the signed digest (release)
├── scripts/check_release_order.py # release.yml: sign and verify, then tags, then release (CI)
├── .github/workflows/image-scan.yml  # Trivy image scan, SARIF; PRs/main/weekly (milestone 2)
├── .github/workflows/scorecard.yml   # OpenSSF Scorecard (milestone 2)
├── .github/workflows/live-osv.yml    # weekly self-scan + canary, real OSV (milestone 2)
├── .hadolint.yaml / .trivyignore  # hadolint threshold; accepted Trivy findings (milestone 2)
├── CHANGELOG.md                   # Keep a Changelog (milestone 1)
├── README.md                      # portfolio README (step 7)
├── pyproject.toml / uv.lock / alembic.ini / .env.example
```

## Parsers (built in step 2)

```
Ecosystem = PyPI | npm            PinStatus = pinned | unverifiable
ParsedDependency(name, normalized_name, ecosystem, version | None, raw_spec,
                 pin_status, unverifiable_reason | None, is_dev, source)
    version is set if and only if pinned; unverifiable_reason if and only if not.
    dedupe_key = (normalized_name, version), the same as the DB unique key.
ParsedManifest(format_name, ecosystem, dependencies, warnings, omitted_warnings)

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
  - adds one warning, after the parser's own, if there are no dependencies at all: nothing was
    checked. It is added here so that every format gets it. Unverifiable dependencies count as
    dependencies.
  - rejects with 422 what can't be stored (`check_storable`), for every format:
    - a NUL or lone surrogate in a name, version, raw spec, reason or warning
    - a name over 300 or a version over 255 characters. Both are in the unique index, where
      PostgreSQL allows 2704 bytes per row. The worst case is 4 * (300 + 255) + 32 = 2252 bytes.
      npm allows 214 and 256; 255 is the longest version the `semver` package accepts. They are
      constants, because a higher value would break the insert.
    - Nothing is cut or cleaned to fit. Raw specs and reasons aren't in an index and have no limit.
- **Limits (`ParseLimits`, from the settings).** Parsers get them in their constructor.
  - **Entries:** `MAX_MANIFEST_ENTRIES` (30,000), counted before deduplication with `EntryCounter`,
    which raises 413 before the work is done.
    - requirements.txt: each requirement, each option, and each word that isn't an option's value.
      Also every `,`, `(`, `and` and `or` in a requirement: extras, specifiers and markers take linear
      but slow time, so a line limit alone doesn't bound them.
    - package.json: the four dependency sections.
    - package-lock.json: `packages`, plus what the root and the workspaces declare in the three
      sections that are checked. The metadata of installed packages isn't counted, because it isn't
      read.
    - Why 30,000: the largest of 12 real lockfiles has 5,267. A 2 MiB requirements.txt with 5,000
      packages has room for about 24,000 sha256 hashes, 29,000 entries together. The slowest accepted
      input takes about 1 s.
  - **Line length:** `MAX_REQUIREMENT_LINE_LENGTH` (32,768 characters) after joining continuations and
    removing the comment. Longer → 422. Room for about 380 sha256 hashes.
  - **Warnings:** `MAX_WARNINGS_PER_SCAN` (100). `WarningList.add()` takes a template and its parts, so
    a warning over the limit is counted but never built. `add_scan_wide()` ignores the limit:
    nothing checked, unidentified workspaces, the two `resolved` warnings, and the three lists of
    advisories (withdrawn, invalid `withdrawn`, unreadable).
    Uploaded text is cut at 200 characters per part; every warning at 2,000, as a backstop.
- **Credentials in URLs** (F18): `core/redact.py: redact_urls()` is the only place that decides what is
  hidden. It takes linear time. Applied twice, it can only hide more. It is applied:
  - in `ParserRegistry.parse()`, to `raw_spec` and `unverifiable_reason` of every format, after parsing
    and deduplication, so it can't change results;
  - in `shorten()`, before the cut, so in every warning (`WarningList`) and every message that quotes
    input. A URL cut before its `@` would still show the password;
  - in `AppError`, to the whole message, including the text that packaging puts in its own errors.
  - `package-lock.json` reads the scheme for "non-registry source (…)" from the redacted URL, unless it
    is a known one.
  - Rules: the user part becomes `***` except a bare `git`; a query becomes `?***`; of a fragment only
    `egg=<name>` and, for git URLs, a commit reference is kept. An `@` in the path is kept if the host
    before it is clear: it has a dot or is `localhost` or an IP address, or the `@` starts a path
    segment (`/@scope`). Otherwise everything up to the last `@` goes. Without a readable host after
    that, so does the rest of the text.
  - `//user@host` without a scheme is found at the start of a word and after quotes, brackets, `=`, `,`,
    `;` and `|`. `a//b@c` is a path.
  - `file:///path` is a path only if `file` is the scheme directly in front of the slashes, and its first
    segment has no `user@` or `user:` (a drive such as `C:` is fine).
  - Text that is only needed for an error or a shown example is built only then, because redaction
    makes `shorten()` slower than a plain cut.
  - Names and versions aren't redacted, because they are results and are sent to OSV.
- **JSON:** nesting too deep for Python, or a number with too many digits, is a 422, also while
  detecting the format.
- **Deduplication:** the key is `(normalized_name, version)`, with empty versions equal. The
  first occurrence is kept, except that a package that is a runtime dependency anywhere keeps
  `is_dev=False`.
  - PyPI versions are compared under PEP 440: `1`, `1.0`, `1.0.0` and `v1` are one dependency with the
    first spelling. The local part is compared too, so `+cu118`, `+cpu` and no local part stay
    separate. Versions that aren't valid PEP 440, and all npm versions, are compared as exact text.
- **Errors:** parsers raise `UnsupportedFormatError` (415) and `ManifestParseError` (422).

**What counts as pinned:**
- **requirements.txt:** exactly one non-wildcard `==` / `===` specifier.
  - Unverifiable: ranges, `==1.*`, bare names, `name @ url`, URL / path / `-e` with `#egg=`.
  - Skipped with a warning: `-r` / `-c` includes, and nameless URL, path or `-e` lines. The warning shows
    nothing of a URL or path.
  - A line that isn't a valid requirement is a local path by pip's rule: a leading dot, a separator (`/`
    or `\`) or an archive ending. pip also checks that the path exists, which isn't possible here. So the
    line stays a 422 if, without extras and marker, it has spaces, quotes, brackets, `://` or any of
    `<>=!~`, or if its marker is invalid: `foo>=1/2` is a typing error, not a folder.
    A marker nested too deeply is a 422 with every version of `packaging`.
  - With `#egg=`, `raw_spec` of a line that only this rule accepts has `***` for everything before the last
    `@`. Lines that the URL and path pattern (`_URL_OR_PATH_RE`) already accepted keep their text.
  - Options (`pip_options.py`) follow pip's syntax: attached, separate or `=` values, unambiguous
    prefixes, quotes, several options per line. Each one gives a dependency or a warning, unless
    it is on the explicit `HARMLESS` list (`--index-url`, `--pre`, `--hash`, ...). Unknown,
    ambiguous or malformed options and stray text get a warning; it never shows the value, which
    could be a credential.
  - Handled: comments, continuations, per-line options, markers. Names normalized per PEP 503.
- **package.json:** an exact semver. `v1.2.3`, `=1.2.3` and `=v1.2.3` all become `1.2.3`.
  - Unverifiable: ranges, partial versions, `*`, dist-tags, git / github / file / workspace /
    `npm:` and other non-registry specs.
  - Sections read: `dependencies`, `optionalDependencies` and `peerDependencies` (runtime), and
    `devDependencies` (dev).
  - `lockfileVersion` present → 422: it is a package-lock.json, and the message says how to submit
    it.
- **package-lock.json v2/v3:** entries in the `packages` map. Each one gives a dependency, a
  warning or a 422, except the root `""` and the project's workspaces.
  - Name: the entry's `name` field wins over the `node_modules/` path segment (aliased
    installs), but only for entries under `node_modules/`. Only a whole segment counts, so
    `my_node_modules/a` is a folder of the project and `@my_node_modules/a` a scoped package.
  - Links (`link` is exactly `true`): skipped only if the folder matches the root's `workspaces`
    patterns (`npm_workspaces.py`); any other linked folder is unverifiable, under the target's
    `name` if it has one. Patterns support plain paths, `*`, `?`, `**` and `!`. Anything
    else, or a pattern, path or total matching cost over the limits, means the link is reported,
    with one warning per scan that some workspaces' dependencies weren't checked. A pattern after
    a `!` pattern also gives the warning, because npm lets it add folders back and we don't.
  - Declared but not installed: `dependencies`, `optionalDependencies` and `devDependencies` of
    the root and workspaces are looked up like npm does (the folder's own `node_modules`, then
    each parent's, by key, so aliases use their own name). Not found → unverifiable. Peer
    dependencies aren't checked, because npm may leave them out.
  - Warning: a folder that is neither a workspace nor a link target, or an entry without a name.
    An entry that isn't an object → 422.
  - `devOptional` counts as runtime.
  - Unverifiable: `git+` / `git:` / `github:` / `file:` resolved sources (any case), and missing or
    non-semver versions.
  - Other `resolved` URLs (`npm_resolved.py`): the entry stays pinned and is sent to OSV. At most two
    warnings per scan, each with a package count and up to 5 examples:
    - Mismatch: the URL has the registry shape `<name>/-/<file>-<version>.tgz`, on any host, but the
      name or version differs from the entry. Build metadata is ignored, aliases use the real name.
    - Other source: not https on `registry.npmjs.org` or `registry.yarnpkg.com`, or not the registry
      shape, or malformed. Shows hosts only.
    - An entry can count in both. A missing `resolved` gives no warning. Credentials, query strings
      and full URLs are never shown.
  - **lockfileVersion 1 is rejected with 422** ("regenerate with npm 7 or newer"). Without a
    `lockfileVersion` it is a 422 too, but the message says how to submit a package.json.
- npm names stay exactly as written (OSV is case-sensitive for npm).
- **Private or custom indexes:** the index a package comes from is never used. Name and version are
  looked up as the public PyPI or npm package, so a private package can get another package's findings,
  or 0 findings because OSV doesn't know it. Its name and version are sent to OSV. Only the `resolved`
  URLs in package-lock.json give a warning; `--index-url`, `--extra-index-url` and `--find-links` are on
  the `HARMLESS` list, and a package.json doesn't name a registry. The README explains this under
  Limitations.

## OSV client (built in step 3)

- **Shared client:** one `httpx.AsyncClient` from the lifespan. Timeouts: connect 5, read 20,
  write 10, pool 5 seconds.
- **User-Agent:** `vuln-scanner-api/<version> (OSV dependency scanner; httpx/<version>)` on
  every request, configurable with `OSV_USER_AGENT`.
- **`query_batch(queries)`** returns the vulns per query, in order, across all pages.
  - Chunked at `OSV_BATCH_SIZE` (≤1000).
  - Only queries with a `next_page_token` are re-sent, and follow-up rounds are chunked too.
  - Pages are merged per query, with repeated IDs dropped.
  - Stops with `TooManyFindingsError` as soon as more than `max_advisory_matches_per_scan` matches
    are listed, counted per query without repeated IDs. The remaining chunks and pages aren't
    requested, so at most the limit plus one response is in memory (and the page tokens, which
    `OSV_MAX_PAGES` bounds).
  - Guards: the result count must match the query count; a repeated token is an error; so is
    still paginating after `OSV_MAX_PAGES` (50) rounds.
  - Each item must be `{}` (no vulnerabilities), have a valid `vulns` (unknown keys are ignored if
    it isn't empty, and an error if it is), or
    have only a non-empty `next_page_token` (nothing on this page, so the next one is read). Anything
    else, such as `{"error": …}`, is a 502.
  - An advisory ID that is empty, over 255 characters (`MAX_ADVISORY_ID_LENGTH`, so that it fits the
    indexes), or has a NUL or lone surrogate is a 502.
- **Local versions:** `OsvService` asks OSV about `2.6.0` when `2.6.0+cu118` is installed
  (PyPI only, and only if the version is valid PEP 440). `2.6.0+cu118` sorts above `2.6.0`, so
  OSV would leave out advisories with `last_affected: 2.6.0`. The report, the database and the
  fix comparison keep the version as written.
- **`get_vuln(id)`** returns the raw record, or `None` on 404. It raises `UnreadableResponseError`, a
  kind of `UpstreamUnavailableError`, if the record can't be read.
- **`get_vulns(ids)`** has at most `OSV_DETAIL_CONCURRENCY` (10) requests in flight. It returns
  `VulnDetails(records, missing, unreadable)`. `missing` holds the IDs that returned 404,
  `unreadable` those whose record can't be read. HTTP errors and timeouts still fail the call.
- **Unreadable record** (`responses.py`): invalid JSON or UTF-8, NaN, infinity or a number that is too
  large, more than 100 levels of nesting, not an object, no text `id` or `modified`, a different `id`
  than requested, a NUL or lone surrogate anywhere, or over the size limit. It isn't retried.
  Wrongly shaped fields inside a record are still treated as missing (below).
- **Response size:** `OSV_MAX_BATCH_BYTES` (8 MiB) → 502; `OSV_MAX_ADVISORY_BYTES` (2 MiB) →
  unreadable. Checked while reading, for the bytes received and for the unpacked body.
  - Only gzip is requested, and it is unpacked here with an output limit: httpx unpacks each chunk
    completely, so a 60 KB chunk could become 60 MB before its size is known.
  - Reading is part of the attempt, so a connection lost halfway is retried. Every response is closed
    before the next attempt; the body of an error status isn't read.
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
  1. the `affected[].severity` of the `affected[]` entries matching P's ecosystem and normalized
     name (CVSS v4 → v3 → v2 within an entry). If several entries match with different
     severities, the highest score wins.
  2. the top-level `severity[]` (v4 → v3 → v2)
  3. `database_specific.severity`, a GHSA label (`severity_source="advisory_label"`)
  4. otherwise UNKNOWN

  Vectors are scored with `cvss.CVSS4` / `CVSS3` / `CVSS2`; the score is kept to one decimal.
  The v2 rating comes from the NVD score bands (<4.0 low, <7.0 medium, else high); v3/v4 0.0 is
  `none`. Of several vectors of the same type, the highest score wins, whatever their order. A vector that
  won't parse is logged (ID and type only) and doesn't stop the others.
  GHSA labels: LOW, MODERATE/MEDIUM, HIGH, CRITICAL; an unknown label gives UNKNOWN.
- **Malformed records:** a field with the wrong shape is treated as missing and logged. It
  never raises, so one bad advisory can't fail a scan; the finding is still reported.
- **Matching a package:** the OSV ecosystem must match exactly; PyPI names are compared after
  PEP 503 normalization, npm names exactly.
- **Fixed versions:** every `fixed` event from `ECOSYSTEM` and `SEMVER` ranges of the matching
  `affected[]` entries, with `last_affected` stored separately. `GIT` ranges are ignored (their
  events are commit hashes). They are deduplicated and sorted by ecosystem semantics
  (`packaging.version` for PyPI, `semver` for npm); values that don't parse are kept, last, in
  string order. The full list is always reported.
- **Recommended fix:** `extract()` takes the installed version.
  - `recommended_fix`: the smallest fixed version greater than the installed one, by the same
    ordering, **preferring stable releases**. A pre-release is recommended only if no stable
    fix is above the installed version, or the installed version is itself a pre-release.
    None if nothing newer is known or the versions can't be compared.
  - `fix_available` is tri-state (`bool | None`), so the report never claims "no fix" without
    proof:
    - `true`: a newer fixed version exists.
    - `false`: proven. No fixed version is above the installed one (or none is listed), and every
      range of every matching `affected[]` entry is a readable `ECOSYSTEM` or `SEMVER` range: it has
      events, each with exactly one key, `introduced` (at least once) or `fixed`, and a version that
      can be parsed. No entry has a `database_specific.last_known_affected_version_range`.
    - `null`: unknown, in every other case. There is no newer fixed version, and:
      - there is a `last_affected` (e.g. lodash.trim) or `limit`: later versions may be safe;
      - an entry has GHSA's `last_known_affected_version_range`, with any value and also next to an older
        `fixed`, for the same reason;
      - there is a `GIT` range, also next to a readable range, because its fix can't be compared;
      - ranges or events are missing, empty or malformed, or there is only a `versions` list;
      - the installed version or a fixed version can't be parsed;
      - the record's details are unavailable (404 or unreadable).
  - `warning`: set when a version can't be parsed (installed, or one of the fixed versions).
    It is also logged. **Step 6 adds these warnings to the scan's warnings**, which are
    persisted in `scans.warnings`, so GET shows them too.
- **No matching `affected[]` entry:** when OSV returns an advisory for a package but none of
  its `affected[]` entries names it (after normalization), or `affected` is malformed,
  severity still falls back to the top-level fields, but `extract()` returns
  `fix_available` null (no proof of "no fix") with a warning that goes into the scan
  warnings.
- **Withdrawn advisories** (`withdrawn` is a valid timestamp with a timezone, not after the scan's "now",
  the same value as for `modified`) are skipped. They stay in the
  cache but are never reported; the scan gets one warning listing their IDs
  (`ignored withdrawn advisories: …`). With any other value except null, such as `"false"`, `""`, a
  number or a future date, the finding is kept, the record isn't cached, and the scan gets a warning
  (`advisories with an invalid withdrawn date, reported as not withdrawn: …`).
  `core/advisory.py: read_withdrawn()` is the only check, used for the report and for the cache. It
  also applies to rows that are already cached.
- **Details unavailable:** when an ID from querybatch returns 404 or an unreadable record, it is kept as a finding with
  severity UNKNOWN, summary "details unavailable", `severity_source="unavailable"`, no
  fixed versions, `recommended_fix` null and `fix_available` null (unknown;
  `fixed_versions.unavailable()`). It counts under `unknown` in the summary.
- **Alias-group deduplication**, per package:
  - IDs that share an alias (union of `id` + `aliases`, merged transitively) form one group.
  - One finding is kept per group: the highest severity, then GHSA, then PYSEC, then the
    lowest id. The other IDs (and their aliases) go into its `aliases`, sorted.
  - A 404 ID that another record lists as an alias joins that group; the scored record wins.
  - **Fix data is merged across the group** (`fixed_versions.merge`): `fixed_versions` and
    `last_affected` are the union; `recommended_fix` is recomputed over the union;
    `fix_available` is true if any member is true, false only if all are false, else null.
    So a fix listed only in the PYSEC copy is still reported.
  - Summary counts are computed after deduplication (per package: an advisory affecting two
    packages counts twice).
- **Findings limits:** over either one the scan fails; findings are never left out.
  - `MAX_FINDINGS_PER_SCAN` (10,000), counted after alias deduplication.
  - Matches, meaning (package, advisory ID) pairs: always 3 times the findings limit (30,000), checked
    while paging through querybatch. An issue normally has one or two IDs (GHSA and PYSEC); the
    real `requests` fixture has 6 IDs for 3 findings. The third is room for more copies and for
    withdrawn advisories, which are only recognised once their details are fetched. It isn't a
    setting of its own, so it can't be set too low.
- **Scan warnings** (persisted in `scans.warnings`, in this order, exact duplicates removed):
  parser warnings, then each kept finding's warnings (the merged version-comparison warning
  under the kept ID plus every group member's own `FixInfo.warning`, e.g. one copy's
  "no affected[] entry"), then the withdrawn-advisories warning, the invalid-`withdrawn`
  warning, and the unreadable-advisories
  warning (`advisory details could not be read, reported as unknown: …`). Each lists up to 50 IDs, then
  "and N more", and are never left out. A 404 gives no warning.
  Parser and finding warnings share the limit of `MAX_WARNINGS_PER_SCAN`. If any were left out, the
  last line is `N more warnings not shown`.
- **Memory:** a full record is only kept until its chunk of 250 is cached. `report_record()` then keeps
  `id`, `aliases`, `withdrawn`, `severity`, the shortened summary, `database_specific.severity`, and of
  the `affected[]` entries that match the scan's packages the package, `ranges`, `severity` and
  `database_specific.last_known_affected_version_range`. It is
  the only definition of these fields. A test runs all report code on objects that fail when a
  removed field is read.
- **Reproducibility:** severity and fixes are copied onto each finding, so a past report stays
  the same after the advisory changes.

## Data model (PostgreSQL 16, step 5)

- Enums are native PostgreSQL enums storing the lower-case values of the Python StrEnums
  (`ScanStatus`, `PinStatus`, `Severity`, `SeveritySource`).
- Constraint names follow `app/db/base.py`; unique keys name every column
  (`uq_<table>_<col1>_<col2>…`).
- No separate index on a foreign key that is already the leading column of a unique key:
  PostgreSQL uses that key for the same lookups.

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
| warnings | text[] | parser warnings (e.g. skipped `-r` includes), version-comparison and no-matching-entry warnings, and the lists of withdrawn, invalid-`withdrawn` and unreadable advisories; default `{}`; persisted so GET returns the same report as POST |
| total_packages, vulnerable_packages, unverifiable_packages | int | summary |
| critical_count, high_count, medium_count, low_count, none_count, unknown_count | int | summary, after alias dedupe; `none_count` (CVSS 0.0) added in migration 0002 |
| created_at, completed_at | timestamptz | |

**scan_dependencies**
| column | type | notes |
|---|---|---|
| id | bigint PK | |
| scan_id | UUID FK → scans ON DELETE CASCADE | served by the unique key below (leading column) |
| name / normalized_name | text | |
| version | text null | null if and only if unverifiable |
| raw_spec | text | e.g. `requests>=2.0`, `^4.17.0` |
| pin_status | enum `pin_status` | pinned, unverifiable |
| unverifiable_reason | text null | e.g. "version range >=2.0" |
| is_dev | bool | |
| | | UNIQUE NULLS NOT DISTINCT (scan_id, normalized_name, version) |
| | | CHECK `version_iff_pinned`: (pin_status = pinned) = (version IS NOT NULL) |
| | | CHECK `reason_iff_unverifiable`: (pin_status = unverifiable) = (unverifiable_reason IS NOT NULL) |

**findings**
| column | type | notes |
|---|---|---|
| id | bigint PK | |
| scan_dependency_id | bigint FK → scan_dependencies ON DELETE CASCADE | served by the unique key below (leading column) |
| vuln_id | text | the kept ID of the alias group. **Not a foreign key**: findings whose details returned 404 have no cached record |
| aliases | text[] | other IDs in the group plus CVE etc., as of scan time |
| summary | text | "details unavailable" for 404s |
| severity | enum `severity` | critical, high, medium, low, none, unknown |
| cvss_score | numeric(3,1) null | |
| cvss_vector | text null | |
| cvss_version | text null | "4.0" / "3.1" / "3.0" / "2.0" |
| severity_source | enum `severity_source` | cvss / advisory_label / none / unavailable |
| fixed_versions | text[] | |
| last_affected | text[] | |
| recommended_fix | text null | smallest fixed version above the installed one, as of scan time |
| fix_available | bool null | true / false / null = unknown; see "Recommended fix" above |
| | | UNIQUE (scan_dependency_id, vuln_id) |
| | | INDEX (vuln_id): "which scans are affected by X" lookups; the unique key above leads with `scan_dependency_id`, so it can't serve them |

**osv_vulnerabilities** (detail cache)
| column | type | notes |
|---|---|---|
| id | text PK | OSV id |
| modified | timestamptz | from OSV; compared with querybatch `modified` |
| withdrawn | timestamptz null | copied from the record for filtering |
| data | JSONB | full OSV record |
| fetched_at | timestamptz | set on every insert or refresh |

Relationships: Scan 1–N ScanDependency 1–N Finding. Findings reference cache rows by ID only.
Dependencies and findings are loaded ordered by id (insertion order).

**Repositories (step 5)**: they never commit. `ScanService` (step 6) owns the scan
transactions (`async with sessionmaker.begin()`: tx A pending, tx B completed, or a separate
one marking it failed), so a failure can't leave a half-saved scan; `OsvService` owns its
short cache transactions.
- `ScanRepository.add(scan)` inserts a scan with its dependencies and findings and returns it
  **re-read from the database**, loaded exactly like `get_with_findings`. Step 6 builds the POST
  response from that object, so POST and GET return identical reports.
- `ScanRepository.get_with_findings(id) -> Scan | None` (selectin loading, ordered by id).
- `ScanRepository.complete(scan) -> Scan` (step 6) flushes the changes, sets `completed` and
  `completed_at` from the database clock, and returns the scan re-read like `add()`.
- `ScanRepository.mark_failed(id, error) -> bool` sets `failed`, the error and `completed_at`.
- `VulnCacheRepository.get_many(ids)` returns the cached records among `ids`.
- `VulnCacheRepository.upsert_many(records)`: `INSERT … ON CONFLICT (id) DO UPDATE … WHERE
  excluded.modified >= osv_vulnerabilities.modified`, so a record is never replaced by an older
  one, unless the stored record has a different id than its key or a `modified` in the future. Duplicate ids in one batch keep the
  newest. A record without an id, or with a missing, invalid, timezone-less or future `modified` (or an
  invalid or future `withdrawn`), is not cached and is logged;
  the scan still uses it. Statements are chunked at 1000 rows/ids. Rows are sorted by id before
  chunking, so concurrent transactions lock them in the same order and can't deadlock.
  Each chunk has its own savepoint. If the database refuses a value in it (SQLSTATE class 22, 23 or
  54, or a value the driver can't send), the chunk is undone and written in halves until only the
  refused record is left out. After 100 refused records in a scan the rest isn't tried. Other errors are raised.

## API shape (report, step 6)

```
ScanReport { id, status, error, filename, format, ecosystem, created_at, completed_at, warnings,
  summary: null | { total_packages, vulnerable_packages, unverifiable_packages,
             findings_by_severity: {critical, high, medium, low, none, unknown} },
  packages: [ { name, version, raw_spec, pin_status, unverifiable_reason, is_dev,
                recommended_version, major_upgrade /* true | false | null */,
                unresolved_findings,
                findings: [ { id, aliases, summary, severity, severity_source,
                              cvss_score, cvss_vector, cvss_version,
                              fixed_versions, last_affected, recommended_fix,
                              fix_available /* true | false | null */,
                              major_upgrade /* true | false | null */, url } ] } ] }
```

- POST returns **201** with `Location: /api/v1/scans/{id}`; GET returns 200. The path is relative,
  starts with `root_path` if one is set, and never uses the `Host` header. Slash redirects are off for
  the same reason.
- Unless `status` is `completed`, `summary` is null and `packages` is empty, so a failed or
  pending scan can never read as "no vulnerabilities"; `error` says why it failed.
- `major_upgrade` is computed when the report is built (not stored): true if
  `recommended_fix` crosses a breaking-version boundary from the installed one; null if there
  is no recommended fix or either version can't be parsed.
  - PyPI: epoch and first release number.
  - npm (step 7): the caret rule, so the first non-zero component of major.minor.patch is
    the breaking one: 1.x → 2.x, 0.1.x → 0.2.x and 0.0.3 → 0.0.4 are all major.
- **Package-level fields (step 7)**, computed when the report is built, no DB change:
  - `recommended_version`: the highest `recommended_fix` (ecosystem ordering) among the
    package's findings with `fix_available` true; null if none.
  - `major_upgrade`: as above, for `recommended_version`.
  - `unresolved_findings`: findings whose `fix_available` is false or null, which upgrading
    to `recommended_version` does not address.
  - `recommended_version` is **not range-verified**: findings store only their fixed versions,
    not their affected ranges, so an advisory with several ranges could still affect it
    (e.g. B affects `<1.3` and `>=1.4,<1.6`, A is fixed in 1.5 → 1.5 is recommended). The
    schema and README say so; range verification is on the roadmap.
- `cvss_score` is a JSON number (one decimal). `url` comes from `OSV_VULN_URL_TEMPLATE`
  (default `https://osv.dev/vulnerability/{id}`).
- Each request builds a cheap `ScanService` / `OsvService` / `OsvClient` around the **single
  `httpx.AsyncClient` created in the lifespan** and the app's sessionmaker.

| Status | When |
|---|---|
| 400 | the body can't be read as a multipart form: malformed, no boundary, more than 1,000 files or fields, or a form field over 1 MiB (Starlette's limits) |
| 413 | request body over `MAX_UPLOAD_BYTES` + `MULTIPART_OVERHEAD_BYTES` (64 KiB): by `Content-Length` before the body is read, or for chunked uploads as soon as the bytes received pass it; an uploaded file over `MAX_UPLOAD_BYTES`; more than `MAX_MANIFEST_ENTRIES` (30,000) entries before dedupe; more than `MAX_DEPENDENCIES_PER_SCAN` (5000) dependencies after dedupe; or more than `MAX_FINDINGS_PER_SCAN` (10,000) findings or 3 times as many matches, in which case the scan is `failed` and the body carries `scan_id` |
| 415 | unknown format, or a `format` the registry doesn't know |
| 422 | malformed content, a requirements.txt line over `MAX_REQUIREMENT_LINE_LENGTH` (32,768 characters), an undecodable file, package-lock v1, a package-lock.json sent as package.json, text that can't be stored or is too long, a bad upload file name, or an invalid request (no file, scan id not a UUID) |
| 404 | unknown scan id, or unknown route, which includes a trailing slash |
| 405 | wrong method; with an `Allow` header |
| 500 | unexpected error; if the scan was already saved it is `failed` and the body carries `scan_id`; the details are only logged |
| 503 | temporary storage is full (ENOSPC or EDQUOT) while an upload is being received; nothing is saved; `Retry-After: 5` |
| 502 | OSV unavailable, a batch response that can't be read or is too large, or the overall deadline passed; the scan is `failed`; body carries `scan_id` |

**Body limit (step 7):** the middleware wraps `receive` and counts the body bytes of every
request (with or without `Content-Length`). Past the limit the wrapped `receive` raises;
FastAPI would turn that into a 400 ("error parsing the body"), so the middleware also wraps
`send`, drops the app's response and answers 413 problem+json with `Connection: close`. If the
app had already started its response, the error propagates and the server closes the
connection. The route never runs and no scan is saved. Starlette's own
`RequestBodyLimitMiddleware` / FastAPI's `max_body_size` were considered: their
`Content-Length` rejection is `text/plain`, which breaks the problem+json rule.

All errors are `application/problem+json`, including unexpected ones and framework errors
(validation, unknown route, wrong method). `problem()` escapes lone surrogates and cuts details at
1000 characters; messages cut the input they echo at 200, so they stay complete; validation details give the field and pydantic's message, not the
raw input value.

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
  - They live in `tests/fixtures/osv/synthetic/` with made-up `SYNTH-*` IDs, so the
    GHSA/PYSEC-only license check on `vulns/` still holds. A test checks each one is listed in
    the README.
  - Files: `SYNTH-CVSS2-ONLY`, `SYNTH-AFFECTED-SEVERITY`, `SYNTH-BAD-VECTOR`,
    `SYNTH-LABEL-ONLY`, `SYNTH-FIX-RANGES`.

## Verification

- `uv run pytest`: unit tests always. Integration tests against Postgres from step 5 (Compose
  locally and in CI, where the test job starts the Compose `db` service). The autouse respx fixture fails any request that isn't
  mocked.
- Integration test database: `TEST_DATABASE_URL` (default `vuln_scanner_test` on the Compose
  database), created if missing and migrated to head once per session through Alembic (so the
  migration itself is tested). Each test runs in a transaction that is rolled back.
  - Postgres unreachable: the integration tests are skipped locally, but fail when `CI` is set.
  - The upgrade → downgrade → upgrade round trip (plus `alembic check`) runs in its own
    throwaway database, created and dropped inside that test, so it can't interfere with other
    tests or depend on their order.
- Key cases:
  - a paginated querybatch merges its pages
  - a cache hit skips the GET, and a stale `modified` triggers a refetch
  - 503 → 200 retry succeeds
  - retries exhausted or the deadline passed → 502, with the scan saved as `failed`
  - a 404 detail lookup → an UNKNOWN finding is kept
  - a withdrawn advisory is not reported
  - a GHSA/PYSEC pair is counted once
  - severity cases: `affected[].severity` preferred, v4-only, v2-only, the GHSA-label fallback
  - fix cases: minimist 1.2.5 → recommended 1.2.6; installed above every fix → none,
    `fix_available` false; unparseable installed version → none, `fix_available` null and a
    warning; lodash.trim (`last_affected` only) → `fix_available` null; a stable fix is preferred over a smaller
    pre-release unless the installed version is a pre-release
  - ranged dependencies are unverifiable and never sent to OSV
  - lockfile v2/v3 accepted, v1 → 422; a lockfile sent as package.json → 422
  - a manifest with no dependencies completes, with a warning in POST and GET
  - hostile manifests (F7) → 422, nothing saved, `/healthz` still works; names and versions at the
    limits are saved, tested with random characters because PostgreSQL compresses repeated ones
  - a lockfile entry with a tarball URL keeps its findings, with a warning that shows only the host
  - more than 5000 dependencies → 413; the limit counts after dedupe and is inclusive
  - full-size (2 MiB) hostile uploads in every format are refused quickly (F8); each limit is tested
    exactly at it and one over; `/healthz` answers while a manifest is parsed
  - findings and match limits (F9): exactly at each and one over, paging that passes the limit partway,
    many local versions of one package, no details fetched after an early stop, the failed scan
    readable through GET; `/healthz` answers while findings and reports are calculated
  - concurrent cache writes in opposite order don't deadlock (F10). A third transaction holds the middle
    row until PostgreSQL reports both writers as waiting, so the test doesn't depend on timing
  - a refused cache write doesn't fail the scan; a cancelled one does; failed queries log no values.
    These tests use the app's own engine, real commits and a throwaway database
  - unexpected OSV responses (F15): each unreadable batch item → 502; each unreadable advisory →
    UNKNOWN while the others keep their severity; size limits exactly at and one over, plain and gzip; a
    bomb is never unpacked; every response closed across retries
  - malformed advisory fields (F16): one record per invalid `withdrawn` and per range that proves nothing,
    each also next to a readable entry with an older and with a newer fix; alias groups with true, false
    and null; the package fields with all three states
  - credentials (F18): a unique secret in every place of every format is absent from POST, GET, every
    column of every table, errors and the log; also with the `@` beyond every limit, with special
    characters in passwords, in malformed URLs, and in random uploads (fixed seed)
  - randomly damaged advisories (fixed seeds) never raise, neither when scored nor when saved
  - chunks (F15b): the report is the same for any chunk size; a scan that hits the shared deadline keeps
    its finished chunks; no transaction is open while waiting on OSV; report code reads only kept fields
  - a record PostgreSQL refuses is the only one not cached; a cached record with a wrong id is replaced
  - `modified` in the future: used but not cached; a row that already has one is refetched and replaced by
    an older record, also by two scans at once; exactly now is cached, a microsecond later isn't
  - upload storage (F11): every file of the form is closed before parsing and before OSV, on every early
    exit and on cancellation; the upload isn't in memory during the OSV wait; a full disk (`/dev/full`)
    gives 503, malformed multipart still 400
  - scan-wide warnings are kept when the warning limit is passed, in POST, GET and failed scans
  - Content-Length over the limit (+ 64 KiB allowance) → 413 before parsing; a file exactly
    at the limit is accepted; a file over it within the allowance → 413 from the file check
  - a chunked upload over the body limit → 413, reading stops at the first chunk past it,
    nothing saved; FastAPI's 400 for the aborted read is replaced (step 7)
  - package `recommended_version` = highest confirmed fix (1.10 > 1.9), findings without a
    confirmed fix counted in `unresolved_findings`; npm 0.x caret rule (step 7)
  - fix data merged across an alias group (GHSA without fix + PYSEC with fix → fix available)
  - a cancelled scan is marked failed ("cancelled"), even if cancelled again meanwhile
  - both OSV calls of a scan get the same `Deadline`; each fits alone, together → 502
  - requests reuse the single lifespan `httpx.AsyncClient`
  - POST and GET return byte-identical reports
- Property tests for the parsers (Hypothesis): `tests/unit/parsers/test_properties.py`, and
  `tests/integration/test_parser_properties.py` for real inserts. The strategies build a manifest from
  parts that each know their packages and warnings, so the expected result never comes from the code
  under test. For all three formats:
  1. nothing is lost: exactly the expected packages, versions, dev flags and warnings; a lockfile entry
     that isn't an object, or a file read as another format, is an error
  2. comments, blank lines, harmless options, unknown JSON keys, line endings and encodings change
     nothing
  3. adding a package never removes or changes another one
  4. any upload gives a result PostgreSQL can store, or a 4xx `AppError`
  5. credentials in URLs are never in the result or the error
  6. deduplicating twice changes nothing, and order doesn't change which packages are reported
  - Profiles in `tests/conftest.py`: `ci` (default) has a fixed seed, no deadline and 100 examples per
    test, 1,000 for "any upload". `long` (`--hypothesis-profile=long`) has random seeds and 100 times
    as many examples.
- CI also runs `alembic upgrade head && alembic check && alembic downgrade base && alembic upgrade head`.
- End-to-end tests run the real app (lifespan included) through ASGI against Postgres, with a
  fake OSV (`tests/integration/osv_mock.py`) that answers only from the frozen fixtures plus
  small OSV-shaped records written inline in tests.
- CI `docker-smoke` (step 7): `docker compose up --build --wait`, then `/healthz`, a scan of
  an unverifiable-only manifest (no OSV call), a chunked over-limit upload → 413, and the
  container user is 10001. Then the api is restarted with `MAX_UPLOAD_BYTES=1000`: a file of about
  2,000 bytes that was a 201 before is now a 413, and a small one still a 201 (nothing in them is pinned).
- `tests/unit/test_compose_settings.py`: `.env.example` lists every app setting with the app's default
  (except `APP_NAME` and `DB_ECHO`), Compose passes each one to the api, and migrate gets only
  `DATABASE_URL`.
- Manual: `docker compose up`, then
  `curl -F file=@tests/fixtures/manifests/requirements.txt localhost:8000/api/v1/scans`, then
  GET the returned id. This one calls the real OSV.

## Releases (milestone 1)

**Version source.** `pyproject.toml` `[project] version` is the only place the version is
written. `app.__version__` reads the installed package metadata; the FastAPI/OpenAPI version
and the OSV User-Agent use it. Versions are MAJOR.MINOR.PATCH, written as normalized PEP 440
(pre-release `1.1.0rc1`, tag `v1.1.0rc1`) so the tag check is a plain string comparison.

**Checks that keep it consistent** (`scripts/release_check.py`, unit-tested):
- `check`, run in CI through `tests/unit/test_release_check.py`: `CHANGELOG.md` follows Keep a
  Changelog (`[Unreleased]` first; released sections are normalized versions, newest first,
  dated `YYYY-MM-DD`, not empty; every section has a link definition) and its newest
  released section is the pyproject version. So a bump and its changelog section land in the
  same PR. Before the first release only `[Unreleased]` exists, which is valid.
- CI runs `uv sync --locked`, which fails if `uv.lock` (which records the project version)
  is out of date with `pyproject.toml`.
- `tests/unit/test_version.py`: package metadata, `app.version` and `/openapi.json` all
  equal the pyproject version.
- `tag <tag> --image <name>`: `check`, plus the tag is exactly `v` + the version and the
  version has a changelog section. Prints `version`, `prerelease` and `image-tags` for
  `$GITHUB_OUTPUT`. `--dry-run` skips the section requirement.
- `notes <version>`: prints that version's changelog section (the release notes).

**Image tags.** A final release gets `X.Y.Z`, `X.Y`, `X` (not for 0.x) and `latest`; a
pre-, post- or dev release gets only its exact tag. `check` guarantees the released version
is the newest in the changelog, so a new release never moves `latest` backwards.

The image is pushed by digest, without a tag. The tags are added only after that digest is signed and
verified, by `scripts/publish_tags.py` (unit-tested with an in-memory registry):
- Before writing anything, it looks up all the tags. If `X.Y.Z` exists with another digest, it fails;
  with the same digest it goes on. If `X.Y`, `X` or `latest` is at a newer version (read from the image's
  `org.opencontainers.image.version` label), it fails, so a late re-run can't move them back.
- A tag counts as missing only if the registry says "not found". Any other error stops it.
- Order: `X.Y.Z`, `X.Y`, `X`, `latest`. Each tag is written for the exact digest
  (`docker buildx imagetools create`, no rebuild) and checked before the next one. At the end all tags
  are checked again.

**Release workflow** (`.github/workflows/release.yml`). Top-level `permissions: {}`; each job
asks for what it needs. Actions are pinned by commit SHA. A concurrency group per ref, never
cancelled. No caches are restored (setup-uv cache, buildx binary cache and build cache are
all off), so a release can't pick up a poisoned cache. Values reach scripts through `env:`,
never as `${{ }}` inside `run:`.

Jobs `verify`, `image`, `tags` and `release` run only on a tag push, each after the one before
it; `dry-run` runs only on a manual run (`workflow_dispatch`).

| Job | Permissions | Steps |
|---|---|---|
| `verify` | `contents: read` | Full-history checkout; the tagged commit must be on `main`; `release_check.py tag`. Outputs version, prerelease flag, and image name (`ghcr.io/<owner>/<repo>`, lower-cased). |
| `image` | `contents: read`, `packages: write`, `id-token: write` | buildx, `linux/amd64`, no cache; pushed by digest only (`push-by-digest=true`, no tags); `provenance: mode=max`, SBOM; BuildKit and the SBOM generator pinned by digest ([Build pins](#build-pins)); OCI `version` / `revision` labels. Then `cosign sign --yes <image>@<digest>` (keyless, by digest, which also covers the attached attestations) and a self-check: `cosign verify` with this workflow's exact identity (`…/release.yml@refs/tags/vX.Y.Z`) and the GitHub OIDC issuer, and `imagetools inspect` confirming a non-empty SLSA provenance and SPDX SBOM. The verify step sets the job's `digest` output, so there is none unless everything passed. |
| `tags` | `contents: read`, `packages: write` | `publish_tags.py` adds the tags to that digest and checks them (see "Image tags"). It can't sign: no `id-token`. |
| `release` | `contents: write` | `gh release create --verify-tag` with the changelog section plus the image reference, digest and the `cosign verify` command; `--prerelease` for pre-releases. |
| `dry-run` | `contents: read` only | `release_check.py tag v<version> --dry-run`, then the same build with provenance and SBOM generation, not pushed. No registry login, no signing, no release, and no `packages` or `id-token` permission. |

`ci.yml` lints `release.yml` with zizmor (a dev dependency, hash-locked in `uv.lock`;
offline audits only). It also runs `scripts/check_release_order.py` (unit-tested), which fails if a build
step has tags, if tagging or the GitHub release can run without the jobs before it, if a step can be
skipped or its failure hidden (`if`, `continue-on-error`), if another step adds a tag, or if a job's
permissions differ from this table.

**Dry run.** Use it on the release branch before tagging (Actions → Release → Run workflow).
With the `v*` tag ruleset a tag can't be deleted, so a failed real run would cost the version
number. It can't test pushing, signing, tagging or the release itself; the release candidate does.

**Release procedure.** Each release is a PR; the tag is pushed after it's merged.
1. A "Release X.Y.Z" PR: set `[project] version`, `uv lock`, rename `[Unreleased]` to
   `[X.Y.Z] - <date>`, add a new empty `[Unreleased]`, and update the link definitions
   (`[Unreleased]: …/compare/vX.Y.Z...HEAD`, `[X.Y.Z]: …/compare/vPREV...vX.Y.Z`, or
   `…/releases/tag/vX.Y.Z` for the first release).
2. Dry run on that branch.
3. Merge, then tag the merge commit on `main` (`git tag vX.Y.Z && git push origin vX.Y.Z`).
4. Check the run: image pushed, signature and attestations verified, tags added, release created. If a
   job failed, see below.

**If a release fails.** Until the signature is verified, the version has no tag and `latest` hasn't moved. Use
"Re-run **failed** jobs", not "Re-run all jobs": it keeps the signed digest. GitHub allows it for 30 days
after the run. If the fix needs a commit, release a new version; tags are never reused.

| Failed job | What exists | What to do |
|---|---|---|
| `verify` | Nothing | Temporary error: re-run failed jobs. Otherwise fix it in a PR and release a new version. |
| `image` | Maybe an untagged image in GHCR, signed or not. cosign keeps a signature under a tag named `sha256-<digest>`; it isn't a version tag. | Same. A re-run builds a new image with a new digest. The old one can stay, or be deleted by hand under the package's versions. |
| `tags`, stopped halfway | A signed image with the first tags (`X.Y.Z` first, `latest` last). The other tags are missing or still at the previous release. | Re-run failed jobs: it checks the existing tags and adds the rest. |
| `tags`, "already exists with another digest" | The tags as they were. The new image has no tag. | Expected after "Re-run all jobs": the existing tag is right if the first attempt signed its digest. If that attempt had stopped halfway, a re-run can't finish it any more; release a new version. If no run of ours signed the tag's digest, find out who pushed it. Never delete or move the tag. |
| `tags`, "is already at" a newer version | A newer release has moved the tags. | Nothing to finish: leave them. |
| `tags`, "points to" another digest | A tag changed during the run. | Find out what moved it before re-running. |
| `release` | The complete signed and tagged image, no GitHub release. | Re-run failed jobs. If it says that the release exists, check that one by hand. |

**v1.0.0: three release PRs.** The first came after milestone 2, so that every release has passed the
full security CI. The other two come after milestone 3.
1. **Release 1.0.0rc1** (released 2026-12-22). Version `1.0.0rc1`; `[Unreleased]` becomes `[1.0.0rc1] - <date>`.
   Tag `v1.0.0rc1`. This tests the full publish path: GHCR push (only the `1.0.0rc1` tag;
   `latest` doesn't move), keyless signing, the workflow's own `cosign verify` and
   attestation checks, and a GitHub release marked as a pre-release. Then make the GHCR
   package public and verify the image from outside CI with the README commands.
2. **Release 1.0.0rc2** (released 2026-12-26), after the fixes of milestone 3. They changed how the image is built, signed
   and tagged (F13, F14), which the dry run can't test. Version `1.0.0rc2`, a section of its own above
   `[1.0.0rc1]`, tag `v1.0.0rc2`, and the same checks as for rc1.
3. **Release 1.0.0.** Version `1.0.0`; a `[1.0.0] - <date>` section above the candidates',
   written for someone new to the project: what v1 does, its limits and its security features. It links to
   the candidates' sections, which stay as released, instead of repeating them. Tag `v1.0.0`: tags `1.0.0`, `1.0`, `1`,
   `latest`.
If a candidate's run fails, see "If a release fails" above; a fix needs a new candidate (`1.0.0rc3`).

## Security CI (milestone 2)

PR CI stays network-free apart from installing tools: tests never call OSV, and the only
workflow that does is the weekly `live-osv.yml`.

**All workflows.** Read-only defaults (`ci.yml`, `image-scan.yml`, `live-osv.yml`:
`contents: read`; `release.yml`, `scorecard.yml`: `permissions: {}`), extra permissions only
on the job that needs them. Every action pinned by commit SHA with a `# vX.Y.Z` comment
(Dependabot updates both). `persist-credentials: false` on every checkout. `ci.yml` and
`image-scan.yml` cancel superseded PR runs (`cancel-in-progress` only for pull requests).
`release.yml`, `scorecard.yml` and `live-osv.yml` set `cache-mode: none`. Container tools
(hadolint, Trivy) are pinned by digest; Dependabot can't update images referenced in
workflows, so those pins are updated by hand.

**Monthly: check the hadolint, Trivy, BuildKit and SBOM generator image pins.** Dependabot
doesn't see them, so once a month:
- BuildKit and the SBOM generator (`release.yml`): see [Build pins](#build-pins).
- hadolint (`ci.yml`): newest release of `hadolint/hadolint`; update the tag and the
  `ghcr.io/hadolint/hadolint` index digest.
- Trivy (`image-scan.yml`): newest release of `aquasecurity/trivy`, and Aqua's security
  advisories (GHSA-69fq-xp46-6x23 and any newer) for affected versions. Prefer a release
  that is a few days old and marked immutable. Update the tag, the
  `ghcr.io/aquasecurity/trivy` index digest and the version in the `cosign verify`
  identity (`…/reusable-release.yaml@refs/tags/vX.Y.Z`).
- Verify each new digest's signature where one exists (Trivy: the same `cosign verify`
  command as the workflow) and that CI passes before merging.

**`ci.yml` (`lint-type-test`, `docker-smoke`; required checks, names unchanged).**
- ruff `S` (bandit): tests ignore `S101`; the five `assert`s in `app/` became explicit checks
  that raise (`TypeError` in the exception handlers, `RuntimeError` for internal
  invariants), because `python -O` strips asserts.
- zizmor (dev dependency, hash-locked) on `.github/` (workflows and `dependabot.yml`),
  offline audits. Default persona: no findings; pedantic only asks for job names, which
  aren't added because they'd rename the required checks.
- hadolint `ghcr.io/hadolint/hadolint:v2.17.0@sha256:fcfb13bc…`, `.hadolint.yaml` with
  `failure-threshold: style` (any finding fails).
- Coverage: `[tool.coverage]` in `pyproject.toml` with `branch = true`, `fail_under = 96`.
  Only CI passes `--cov`, so local runs without Postgres don't trip it.

**`image-scan.yml` (informational, not a required check).** PRs, main, weekly, manual.
Builds the image, saves it as a tarball, and scans the tarball (Trivy never gets the
Docker socket) running as the runner user. Trivy: `ghcr.io/aquasecurity/trivy:0.77.0` by
index digest `sha256:6c905f47…`. 0.77.0 (2026-12-01, an immutable release) is well after
GHSA-69fq-xp46-6x23, which lists only 0.69.4 (all channels) and Docker Hub 0.69.5/0.69.6 as
affected. Before it runs, `cosign verify` checks the digest against Trivy's release
identity (`…/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v0.77.0`,
GitHub OIDC issuer). The database comes from `ghcr.io/aquasecurity/trivy-db:2` (not the
default `mirror.gcr.io`, a Docker Hub mirror), cached per day with `actions/cache`. Two
passes: all findings to SARIF (`category: trivy-image`, uploaded even if the gate fails),
then the gate `--ignore-unfixed --severity HIGH,CRITICAL --exit-code 1`. Accepted findings
go in `.trivyignore`, each with a reason and a review date. Version check and telemetry off.

**`scorecard.yml`.** Main, weekly, `branch_protection_rule`; follows the action's own
example so published results are accepted (no workflow-level env or write permissions; the
job uses only checkout, scorecard-action and upload-sarif). `publish_results: true` for the
README badge. No PAT, so Branch-Protection may score partially.

**`live-osv.yml` (weekly, manual).** Starts the Compose stack, then `scripts/live_check.py`
(unit-tested offline in `tests/unit/test_live_check.py`; reports parsed with the API's own
`ScanReport` schema):
- `self-scan`: `uv export --no-dev` → POST. Fails on any runtime finding (any severity,
  `unknown` included) or unverifiable runtime dependency. `--only-dev` is scanned and
  reported, not gated.
- `canary`: `PyYAML==5.3.1`, `Django==3.2.0`. CVE-2020-14343, CVE-2021-35042 and
  CVE-2022-28346 must each be reported (matched by id or alias) with severity at least high
  and `fix_available: true`; no two findings of a package may share an alias. IDs were
  confirmed against live OSV on 2026-12-21 (GHSA and PYSEC copies of each exist). No counts
  are asserted.
- A failing scheduled run is reported by GitHub's usual workflow-failure notification.

**Dependabot.** `cooldown: default-days: 7` on every ecosystem (zizmor `dependabot-cooldown`):
version updates wait a week after a release. Security updates aren't delayed.

**uv pin (one version everywhere).** The Dockerfile's `ghcr.io/astral-sh/uv:X.Y.Z@sha256:…`
image is the source. Every `astral-sh/setup-uv` step sets `version: "X.Y.Z"`,
`require-checksums: true` and `checksum:` (SHA-256 of `uv-x86_64-unknown-linux-gnu.tar.gz`;
all jobs run on ubuntu-latest). `scripts/check_uv_pin.py` (CI step in `lint-type-test`,
unit-tested in `tests/unit/test_check_uv_pin.py`) fails if any step's version differs from
the Dockerfile, a step lacks `require-checksums: true` or a checksum, or steps disagree on
the checksum. A wrong checksum fails setup-uv itself, so CI catches a stale one.
- **Dependabot updates of the uv image must bump both together.** Dependabot's docker PR
  changes only the Dockerfile, so its CI fails on the check until the same PR also updates
  `version` and `checksum` in every setup-uv step (`ci.yml`, `live-osv.yml`,
  `release.yml`). Take the checksum from the uv release's
  `uv-x86_64-unknown-linux-gnu.tar.gz.sha256` and confirm it matches the `sha256` for that
  version and platform in `astral-sh/versions` `v1/uv.ndjson` (setup-uv's manifest).
- **No `[tool.uv] required-version` in `pyproject.toml`** (the check rejects it):
  Dependabot relocks with its own bundled uv (0.13.7 on 2026-12-21) and fails with
  `ToolVersionNotSupported` on any mismatch, which would stop its uv updates, security
  updates included. Local development isn't pinned; any recent uv reads `uv.lock`.
- A new uv series (0.15) also changes the `uv_build` range in `pyproject.toml`; see below.

### Build pins

A release build runs no third-party code that is chosen by name or tag alone.
`scripts/check_build_pins.py` (CI step in `lint-type-test`, unit-tested in
`tests/unit/test_check_build_pins.py`) fails on a build backend other than `uv_build` in our uv
series, an image without a digest in the Dockerfile or `release.yml`, a `# syntax` line without a
digest, and a setup-buildx or build-push step without its pin. The dry run and the release must use
the same pins.

| What the release downloads or runs | Pinned by | Updated by |
|---|---|---|
| GitHub Actions | commit SHA | Dependabot |
| Python and uv images (Dockerfile) | tag + index digest | Dependabot; a uv update also needs the manual steps under "uv pin" |
| Python packages | hashes in `uv.lock` | Dependabot |
| uv on the runner | version + SHA-256 in each setup-uv step | **by hand**, with the uv image |
| Build backend `uv_build` | the copy inside the uv binary; range in `pyproject.toml` | **by hand**, with a new uv series (Dependabot ignores it) |
| Dockerfile frontend | built into BuildKit; no `# syntax` line | with BuildKit |
| BuildKit `moby/buildkit` | version + index digest in `driver-opts` | **by hand**, monthly |
| SBOM generator `docker/buildkit-syft-scanner` | version + index digest in `sbom` | **by hand**, monthly |
| cosign | version and SHA-256 inside the SHA-pinned cosign-installer | Dependabot, with the action |
| Python on the runner (`uv sync`) | version and SHA-256 inside the uv binary (3.12.16 for uv 0.14.0) | with uv |

Not pinned by us:
- **The runner image** (`ubuntu-latest`) with its Docker, buildx, `gh`, `jq`, `curl` and `git`. GitHub
  updates it. buildx isn't downloaded: setup-buildx uses the preinstalled one. Its `version` input
  isn't set on purpose, because the action then downloads the binary without checking a checksum or
  signature. If the runner ever had no buildx, the action would download the latest one that way.
- **Sigstore's trust root**: cosign fetches it at run time and verifies it with the root keys inside the
  cosign binary (TUF).

QEMU isn't used (only `linux/amd64`, and no setup-qemu step).

**Updating BuildKit and the SBOM generator by hand.**
1. Pick the newest release of `moby/buildkit` (`vX.Y.Z`) and `docker/buildkit-syft-scanner`
   (`vX.Y.Z`; the image tag has no `v`) that is at least 7 days old. Read the release notes.
2. Get the index digest: `docker buildx imagetools inspect moby/buildkit:vX.Y.Z` (the `Digest:` line
   at the top), and the same for `docker/buildkit-syft-scanner:X.Y.Z`.
3. Change every occurrence in `release.yml` (the dry run and the release), then run
   `uv run python scripts/check_build_pins.py`.
4. Run the release dry run from the branch (Actions → Release → Run workflow) and look for the new
   digests in the "Pulling BuildKit image(s)" and "generating sbom" lines of the log.

**Moving to a new uv series.** With the uv image and the setup-uv steps, set
`requires = ["uv_build>=0.Y.0,<0.(Y+1)"]`. The Docker build installs the project with `--offline`, so
it fails if uv can't use its bundled backend.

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

**2026-12-20: step 5 requirements (noted before step 4)**
- `findings.vuln_id` gets its own index; it is not a foreign key, and the unique key
  `(scan_dependency_id, vuln_id)` can't serve lookups by `vuln_id` alone.
- `scans.warnings` (`text[]`) stores the parser warnings, so `GET /scans/{id}` returns the same
  report as the `POST` that created it.

**2026-12-20: step 4 decisions**
- `GIT` ranges are excluded from fixed versions (their events are commit hashes).
- When several matching `affected[]` entries carry different severities, the highest wins.
- Malformed record fields are treated as missing and logged, never raised.
- `Severity` / `SeveritySource` live in `app/core/types.py` so the step 5 models don't import
  services. Helpers for matching `affected[]` entries are in `app/services/osv_record.py`.
- `FixInfo` gains `recommended_fix`, `fix_available` and `warning`; `extract()` takes the
  installed version. `recommended_fix` and `fix_available` are copied onto findings (new
  columns) and returned in the report.
- `fix_available` is tri-state: `null` means unknown (unparseable versions, 404 details).
- `recommended_fix` prefers stable releases; a pre-release only if no stable fix is newer or
  the installed version is a pre-release.
- `FixInfo.warning` (unparseable versions) goes into the persisted scan warnings in step 6.

**2026-12-20: step 5 decisions**
- Integration tests are skipped locally when Postgres is unreachable and fail when `CI` is set.
- Repositories never commit; `ScanService` owns the transaction.
- `ScanRepository.add()` returns the scan re-read from the database; the POST response is built
  from it, so POST and GET return identical reports.
- Dropped the separate indexes on `scan_dependencies.scan_id` and `findings.scan_dependency_id`
  (each is the leading column of a unique key).
- Unique-key names include every column (`column_0_N_name`).
- `severity_source` is a PostgreSQL enum instead of free text.
- `scan_dependencies` CHECK constraints mirror the `ParsedDependency` invariants.
- The migration round-trip test uses its own throwaway database.
- `0001` drops its enum types on downgrade (autogenerate leaves them behind).
- Tests run Alembic with `alembic.ini`, like the CLI. `alembic/env.py` calls `fileConfig(...,
  disable_existing_loggers=False)` so running migrations doesn't disable the app's loggers
  (which broke `caplog` tests depending on test order). `alembic.ini` sets
  `path_separator = os`.

**2026-12-21: step 6 decisions**
- `findings_by_severity` gains `none` (CVSS 0.0); migration 0002 adds `scans.none_count`.
- Reports of scans that aren't `completed` have `summary: null` and `packages: []`, plus an
  `error` field, so a failed scan never reads as clean.
- No matching `affected[]` entry for the package → `fix_available` null and a scan warning
  (never "no fix" without proof); done in `extract()` (see the review changes below).
- Alias groups merge fix data: union of fixed versions, `recommended_fix` recomputed,
  `fix_available` true if any member is true, false only if all are false, else null.
- Withdrawn advisories that matched are listed in one scan warning.
- A request whose `Content-Length` exceeds `MAX_UPLOAD_BYTES` is rejected (413) by middleware
  before the body is parsed; the router still checks the file for chunked uploads.
- On cancellation the scan is marked failed ("cancelled") under `asyncio.shield`, then the
  cancellation is re-raised.
- The scan is saved `pending` first (tx A), OSV is queried with no transaction open, and
  results are saved in tx B; `ScanRepository.complete()` added. Services get the
  sessionmaker (not a session) so the failure path runs on a fresh session.
- POST returns 201 + `Location`; `cvss_score` is a JSON number; error bodies of failed scans
  carry `scan_id`; unexpected errors become 500 `ScanFailedError`.
- `get_scan_service` wraps the single lifespan `httpx.AsyncClient` (tested).
- `OSV_VULN_URL_TEMPLATE` setting for finding links (no hard-coded URL).

**2026-12-21: step 6 review changes**
- The Content-Length check allows `MULTIPART_OVERHEAD_BYTES` (default 64 KiB) on top of
  `MAX_UPLOAD_BYTES`, so a file at the limit isn't rejected for its multipart wrapping.
- Counting body bytes of chunked uploads is deferred to step 7 (known gap above).
- `extract()` returns `fix_available` null with a warning when no `affected[]` entry matches
  (previously false); the separate check in the service was removed. Group findings keep
  every member's warning.
- `FindingOut.major_upgrade` (`bool | null`), computed in the report builder; no DB change.

**2026-12-21: step 7 decisions**
- The middleware (renamed `BodySizeLimitMiddleware`) counts body bytes of every request and
  answers 413 problem+json once they pass the limit, replacing the app's response; the known
  gap from step 6 is closed. Starlette's built-in limit was not used (plain-text 413).
- `PackageReport` gains `recommended_version`, `major_upgrade` and `unresolved_findings`,
  computed in the report builder (no DB change). `recommended_version` is not range-verified
  (documented; on the roadmap).
- npm `major_upgrade` follows the caret rule (0.1 → 0.2 and 0.0.3 → 0.0.4 are major). This
  reverses the step 6 rule "0.x → 0.y is not major"; the unit test case was flipped with
  approval.
- Docker: base images pinned by tag + multi-arch digest (python 3.12-slim, uv 0.14.0,
  postgres 16-alpine); runtime code owned by root (read-only for uid 10001); `HEALTHCHECK`
  via Python urllib; uvicorn `--no-server-header`, graceful shutdown 20s.
- Compose: one-shot `migrate` service (the api starts only after it succeeds); api with
  read-only root filesystem + `/tmp` tmpfs (upload spool), `cap_drop: ALL`,
  `no-new-privileges`, `init`; ports bound to 127.0.0.1; credentials and the api host port
  (`API_PORT`) from environment variables with local-only defaults.
- CI: the `docker-build` job became `docker-smoke` (no network access to OSV).
- `.github/dependabot.yml`: weekly docker, docker-compose, github-actions and uv updates.

**2026-12-21: Dependabot and CI database**
- Dependabot ignores postgres major updates; v1 stays on PostgreSQL 16 (Dependabot PR #10,
  16 → 19, was closed: the 18+ images move the data directory, and existing data needs
  dump/restore or `pg_upgrade`). Digest and minor updates still come through.
- The CI test job uses the Compose `db` service instead of a separate service container, so
  tests run on exactly the image pinned in `docker-compose.yml`.

**2026-12-21: v1.1+ roadmap**
- Added the [v1.1+ roadmap](#v11-roadmap): six milestones, each its own PR, plus a list of
  later work.

**2026-12-21: milestone 1 (release tooling) decisions**
- The version stays `0.1.0` in this PR. The version bumps and dated changelog sections come
  in the release PRs after milestone 2, so 1.0.0 includes milestone 2.
- Versions must be MAJOR.MINOR.PATCH (normalized PEP 440, no epoch or local part); `1.0`
  would give duplicate image tags.
- No `docker/metadata-action`: `release_check.py` computes the tags (one fewer third-party
  action, and it understands PEP 440 pre-releases).
- The changelog check runs as a unit test (so it runs in CI and locally); `uv sync --locked`
  replaces `uv sync --frozen` in CI.
- `workflow_dispatch` dry run, as a separate job with only `contents: read` (review change).
- zizmor is a dev dependency (hash-locked in `uv.lock`), not `uvx` (review change); CI lints
  `release.yml` with it now, every workflow from milestone 2.
- v1.0.0 is released through two PRs: `1.0.0rc1` (tagged, to test the full publish path),
  then `1.0.0` (review change).
- `app/main.py` used a hard-coded `"0.1.0"`; it now uses `app.__version__`.

**2026-12-21: milestone 2 (security CI) decisions**
- The pinned CI Postgres service is gone (#11), so nothing to pin there; CodeQL stays on
  GitHub's default setup (no workflow).
- Actions pinned at the versions in use (checkout v7.0.1, setup-uv v7.6.0), not the newest
  majors.
- Trivy only via its GHCR image, pinned by digest, signature verified on every run; DB from
  GHCR; `image-scan` is informational, not required (review decisions).
- zizmor runs on all of `.github/` (dev dependency, not `uvx`).
- Coverage `fail_under = 96` with branch coverage; amd64 only; the self-scan fails on any
  runtime finding (review decisions).
- Added beyond the plan: Dependabot cooldown (zizmor finding), `cache-mode: none` on the
  release, Scorecard and live workflows, Trivy scans a tarball instead of using the Docker
  socket, and a test that the exception handlers still reject unexpected types.
- Hypothesis moves to milestone 3 (parser property tests).
- `cache-mode` is documented in GitHub's workflow syntax reference
  (https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#cache-mode);
  kept (review check). Pins of container tools are checked monthly (review change).

**2026-12-21: uv pin (before 1.0.0rc1)**
- setup-uv 7.6.0 → 10.4.2 (Dependabot PR #15, reviewed: no breaking change affects us;
  every workflow sets `enable-cache` explicitly).
- uv 0.14.0 everywhere: pinned in each setup-uv step with `require-checksums: true` and an
  explicit checksum (setup-uv 10.4.2 bundles checksums only up to 0.13.12), and kept equal
  to the Dockerfile image by `scripts/check_uv_pin.py`.
- Planned `required-version` in `pyproject.toml` dropped: it breaks Dependabot's uv
  updates (review decision).

**2026-12-22: 1.0.0rc1 released with four pins younger than 7 days**
- The 7-day rule for versions pinned by hand was added in the release PR (#17). Four existing pins were
  younger. The PR listed them, and it was merged and released the same day without changing them:

  | Pin | Released or built |
  |---|---|
  | `python:3.12-slim` (in the image) | 2026-12-19 |
  | uv 0.14.0 (builds the image) | 2026-12-17 |
  | hadolint v2.17.0 (CI only) | 2026-12-18 |
  | `postgres:16-alpine` (Compose and CI) | 2026-12-16 |

- This exception was for 1.0.0rc1 only. 1.0.0rc2 has the same four digests and needs none: all were at
  least 7 days old on 2026-12-26.

**2026-12-22: milestone 3 (review round) decisions**
- `requirements.txt` options: anything not on the harmless list gives a warning, including text
  that pip itself ignores (a second `-r` on a line, a requirement after `--pre`). `shlex.split`,
  which pip uses, isn't used because it takes quadratic time on long words.
- PyPI local versions (`2.6.0+cu118`) are sent to OSV as their public version (`2.6.0`), without
  a scan warning. npm build metadata and versions that aren't valid PEP 440 (`===foo+bar`) are
  sent unchanged.
  - Accepted limit: an advisory whose own range uses a local version could be missed. PyPI
    doesn't accept uploads with local versions, so such ranges should be rare.
  - A vendor build that backports a fix is still reported as affected.
- `package-lock.json` entries are never dropped silently. npm stores workspaces and `file:` folders
  alike (`link: true`), and an `overrides` entry leaves no `file:` spec, so workspaces are
  recognised by the root's `workspaces` patterns. When unsure, the link is reported.
  - Matching cost is limited by counting steps, not time, so a report doesn't depend on the machine.
  - Accepted limits: missing dependencies of installed packages aren't checked. Projects using
    unsupported patterns such as `{apps,libs}/*` see their own workspaces as unverifiable, those
    packages' declared dependencies aren't checked, and the scan has a warning.
- A lockfile sent as `package.json` is rejected instead of being parsed as a lockfile, so the format
  never changes silently. A manifest with no dependencies isn't an error, because a project may
  really have none; the scan completes with a warning.
- Lockfile entries with an unexpected `resolved` URL are warned about, not made unverifiable, because
  that would lose the findings of everyone using a private registry or mirror.
  - A URL with a backslash is treated as malformed: Node reads `\` as `/`, so
    `https://evil.example\@registry.npmjs.org/` downloads from `evil.example`.
  - A bundled package that has a `resolved` URL is checked too. Otherwise `inBundle: true` could be
    used to hide a wrong URL.
- A bad upload file name (NUL, lone surrogate, over 255 characters without its folders) is a 422, not
  replaced by a safe name. The report shows the name that was sent, and the name also decides the
  format. File systems don't allow such names, so no real upload is affected.
- The catch-all 500 handler logs the traceback itself. Starlette then re-raises the error, so uvicorn
  logs it a second time; accepted, because the log must not depend on the server.

**2026-12-23: milestone 3, parse limits (F8)**
- The input limits are the main protection. The worker thread only keeps other requests running: a
  cancelled request doesn't stop it, and a single C call such as `json.loads` still holds the
  interpreter (about 0.2 s for the worst 2 MiB of JSON).
- The line limit alone wasn't enough. Long extras, markers and nested parentheses take linear time, so
  spreading them over many shorter lines was as slow (up to 6 s). Their parts count as entries.
- Going over the entry or line limit rejects the manifest. Warnings are the only thing left out, and
  the report says how many. The count can include repeats of a warning, because warnings over the limit
  aren't built and so can't be compared.
- Comments don't count towards the line limit, and blank and comment lines aren't entries.

**2026-12-23: milestone 3, findings limit (F9)**
- The two findings limits fail a scan instead of rejecting the upload, because the number of findings
  is only known after OSV has answered. The status is 413 with its own title, "Too many findings".
- The match limit is derived from the findings limit instead of being a setting. A scan with fewer
  than 10,000 findings can still pass it if it averages more than 3 listed IDs per finding, withdrawn
  ones included. It then fails with a clear reason, like any other scan over a limit.
- Merging equal PyPI versions means OSV is asked about the first spelling only. A live
  check on 2026-12-23 (6 queries, compared by advisory ID) found no difference: django `3.2`, `3.2.0`,
  `3.2.0.0` and `v3.2` each returned the same 72 IDs, `4.0rc1` and `4.0.RC-1` the same 28.
- Findings and reports are calculated in a worker thread. For a scan of 10,000 findings the longest
  time the event loop was held fell from 1.2-2.3 s to 0.5-0.8 s (POST) and from 0.4-0.7 s to 0.1-0.3 s
  (GET). What remains is SQLAlchemy writing and reading 10,000 rows, and up to about 0.1 s for the
  response. Severity isn't cached per advisory, because that wouldn't shorten what remains.
- The POST report is still built inside the transaction, so if that fails or is cancelled the scan isn't
  left as both completed and failed.
- A scan below the match limit can still need up to 30,000 different advisory records. They were all in
  memory at once until F15b.

**2026-12-23: milestone 3, cache writes (F10)**
- Only `SQLAlchemyError` from the write transaction is caught. A failed cache read still fails the scan,
  and so do cancellation and bugs during the write. A database that is down still fails the scan, because
  its findings can't be saved.
- One record that PostgreSQL refuses (such as a NUL in an advisory) means none of that scan's fetched
  records are cached. They are fetched again by the next scan. Skipping only the bad record is part of
  F15.
- `hide_parameters=True` wasn't enough to keep values out of logs: PostgreSQL quotes the whole row in
  "Failing row contains ...", and asyncpg quotes an argument it refuses. A `handle_error` listener on the
  engine replaces these messages with the error type, SQLSTATE and constraint name. This also covers the
  traceback that uvicorn logs itself.
- The log of a failed scan has the traceback and error types but no messages, for every kind of error. A
  bug is a little harder to diagnose, but a message can quote uploaded text.
- PostgreSQL's own server log can still quote rows; that is a setting of the database, not of the app.

**2026-12-23: milestone 3, upload storage (F11)**
- FastAPI closes a form's files only after the response, so the route closes the whole form itself, right
  after reading the file. A file under a field name we don't use is spooled too, so closing only `file`
  wouldn't be enough.
- The size of the Compose tmpfs (16 MiB) stays the same.
- Remaining limit: several slow uploads that are being received at once can still fill `/tmp`. Eight of
  2 MB are enough, and further ones get a 503 until some finish. The app can't prevent that; it needs a
  reverse proxy that buffers requests or limits them per client, or rate limiting.
- FastAPI reports any error while receiving a form as a 400, with the original error as its cause.
  `errors.py` turns it into a 503 only if that cause is ENOSPC or EDQUOT.
  The 503 doesn't set `Connection: close`: a client that is still sending would get a connection reset
  instead of the response. uvicorn discards the rest of the body.
- Checked in the real container with an OSV that takes 8 s and 12 overlapping 2 MB uploads: 8 succeeded
  and 4 got a 400 before, all 12 succeed now. The same with a small file plus 1.9 MB under another field
  name.

**2026-12-23: milestone 3, unexpected OSV responses (F15a)**
- F15 is split: this part is about responses we can't read, F15b about memory when a scan needs many
  advisories.
- An item with only a `next_page_token` isn't treated as unreadable, because the next page gives the
  answer. A null or empty token without `vulns` is a 502.
- Response limits: a match takes about 75 bytes in real responses, so the 30,000 matches a scan can have
  take about 2.3 MB, even if one response had them all. 8 MiB leaves room for page tokens. The largest
  of about 190 real advisories we have has 13 KB, so 2 MiB is 150 times that. It is generous because an
  advisory over it loses its severity.
  - Raising `MAX_FINDINGS_PER_SCAN` a lot can also need a higher `OSV_MAX_BATCH_BYTES`.
- A record that is read but that PostgreSQL still refuses is used for the scan and only not cached.
- `severity.py` needed no change: 180,000 mutated CVSS vectors gave only errors it already handles. In
  `fixed_versions.py`, a range `type` that is a list or object also raised; it is ignored now.

**2026-12-23: milestone 3, memory for many advisories (F15b)**
- Measured with 30,000 different advisories (5,000 packages, 10,000 findings, real records of 3.3 KB on
  average), the real app under uvicorn and a local fake OSV, on 2 cores. Peak memory above idle:

  | | Before | After |
  |---|---|---|
  | all cached | 563 MB | 139 MB (up to 144 MB when repeated) |
  | all fetched | 573 MB | 134 MB |

- Loading in chunks alone wasn't enough (197 MB). The kept copies are also dropped before the findings
  are saved, OSV's list of matches is dropped before loading, and short repeated text is shared.
- Repeated text is shared through a dict that belongs to one scan, not with `sys.intern`: Python 3.12.3
  (Codespace) never frees interned text, 3.12.16 (Docker image) does, and `requires-python` allows both.
  Five cached scans in a row in one process on 3.12.3, each with 30,000 other advisories:

  | Scan | Peak, `sys.intern` | Peak, dict | Live memory blocks kept, `sys.intern` | dict |
  |---|---|---|---|---|
  | 1 | 137 MB | 139 MB | 87,000 | 42,000 |
  | 2 | 143 MB | 138 MB | 133,000 | 43,000 |
  | 3 | 153 MB | 144 MB | 178,000 | 42,000 |
  | 4 | 155 MB | 144 MB | 223,000 | 43,000 |
  | 5 | 158 MB | 138 MB | 267,000 | 42,000 |

  The process itself stays up to 144 MB above idle after a scan, because Python keeps freed memory for
  reuse. One test checks that memory doesn't grow per scan, another that `sys.intern` isn't used in
  `app/`, because the first can't notice it on a Python that frees interned text.
- The longest time the event loop is blocked is still about 1 s, while SQLAlchemy saves 10,000 findings.
  It isn't caused by the advisories, and only large scans have it.
- Chunk size: 100 and 250 need the same memory, 1,000 about 15 MB more. It is a constant, not a setting.
- Cached records are all looked up first, and only then the missing ones fetched in full chunks. Doing
  both per chunk would wait for OSV once per chunk even if each had only one stale record.
- Once a cache write fails, or 100 records were refused, the scan caches no more. Otherwise a broken
  cache would be tried again for each of up to 120 chunks.
- If a single chunk can't be fetched within the deadline, nothing of it is kept. That needs an OSV that
  takes over 2 s per advisory.
- Reports were compared before and after for the 12 real lockfiles from F4 and all 21 advisory
  fixtures, with an empty and a filled cache: byte-identical apart from the scan id and timestamps.

**2026-12-24: milestone 3, malformed advisory fields (F16)**
- `last_affected` without a newer fixed version gives `fix_available` null, not false: versions after it
  may be safe, so "no fix" would mislead.
- A `GIT` range also prevents false when it is next to a readable range without a newer fix. Its fix may
  be newer, and commits can't be compared with versions.
- An event with two keys, or an `introduced` that isn't a version, counts as malformed. OSV allows one
  key per event.
- These cases give no scan warning. The value itself says "unknown", and `last_affected` alone is
  common, so warnings about it would crowd out others.
- `recommended_version`, `major_upgrade` and `unresolved_findings` needed no change: only findings with
  true give a recommendation, and null already counted as unresolved.
- No new field is kept in memory: `ranges` was already kept, and entries with only `versions` are
  recognised by their missing `ranges`.
- Reports were compared before and after for all 21 advisory fixtures at 21 installed versions and for
  the 12 real lockfiles, with an empty and a filled cache. Only `fix_available` changed, from false to
  null, in four packages with `last_affected` and no fix: `lodash.trim` and `lodash.trimend`
  (GHSA-29mw-wpgm-hmr9), `lodash.template` and `lodash-template` (GHSA-35jh-r3h4-6jhm). None of the
  lockfiles has them.

**2026-12-24: milestone 3, credentials in URLs and `Location` (F18)**
- Redaction is in `shorten()` instead of at each call, so that a new message can't forget it or cut
  first.
- Some URLs can be read in two ways. `https://user:12/ab@host` could be a password with a slash or a
  host with a port. Hiding more is preferred, so a git URL on a host without a dot loses its host and
  path: `git+https://gitserver/a.git@v1` is shown as `git+https://***@v1`. With a dot in it, the first
  part is read as the host, as pip and npm do.
- A token without a password after a single slash (`/token@host`, `file:/token@host`) can't be told from
  a normal path, so it is kept.
- Redacting twice gave another text for about 1 in 2,500 random strings. One cause was an empty user part
  (`https://@host`), which got a `***` that looked like the end of a longer user part. It is now left
  alone. Jumbles of URL parts can still lose more the second time; they never show more.
- A bare fragment of a git URL is a commit reference by definition, so it is kept.
- Rows saved by older versions keep their text (no migration). README and CHANGELOG advise deleting those
  scans and rotating the credentials.
- `Location` is now relative, as this plan always said. Approved: slash redirects are turned off, because
  Starlette builds their absolute URL from the `Host` header.
- The 12 real lockfiles, 9 small npm lockfiles and the repository's manifests give the same packages,
  queries, texts and warnings as before. None of them has credentials in a shown text.

**2026-12-24: milestone 3, property tests for the parsers**
- Hypothesis 6.177.0, a dev dependency only; the Docker image is built without dev dependencies.
- The tests were checked by putting F2, F3, F4, F5 and F7 back one at a time, in a copy of the
  repository. Each part of each bug is caught with the fixed seed. The first version of the hostile
  uploads missed deeply nested JSON and over-long versions, because too few uploads got past the first
  checks.
- The fixed seed gives the same examples for the same command and code. Hypothesis also uses constants
  from the loaded app modules, so changing one in `app/` can change the examples.
- A comment after a requirement (`a==1  # x \`) that ends in a backslash isn't generated: pip then drops
  the next line, and so do we. A whole comment line that does is generated (F2).
- Not generated, because it is documented as not covered (F18): a secret in a URL's path, or a URL
  written as an exact version (`a===https://…`).
- First run of the `long` profile: 290,000 random examples (20 minutes, two processes) found no bug.

**2026-12-24: milestone 3, release build pins (F13)**
- hatchling is replaced by `uv_build`. It wasn't in `uv.lock`, so each build downloaded the newest one.
  uv now uses the copy inside its binary.
- The installed files, version and dependencies are the same as before. What differs: the metadata
  format version (2.5 → 2.3), the order of its fields, the generator name, and the name of the
  `.pth` file of the editable install. A wheel, which we don't publish, no longer has a copy of
  LICENSE: `uv_build` wants `license-files` for that, and then the Docker build would need LICENSE too.
- The `# syntax` line is removed; the pinned BuildKit builds the file with its own frontend.
- BuildKit v0.35.2 (2026-12-10) and the SBOM generator 1.13.0 (2026-11-24) are pinned by digest. They
  are the versions the tags pointed to, so the release doesn't change tools.
- The rules are in a new script instead of `check_uv_pin.py`, whose tests use repositories that the new
  rules reject.
- Dependabot also reads `[build-system] requires`, so `uv-build` is ignored there. Otherwise its grouped
  Python update would raise the range and fail the check.

**2026-12-25: milestone 3, tags after signing (F14)**
- The image was pushed with all its tags, `latest` included, and signed afterwards. It is now pushed by
  digest; a new `tags` job adds the tags after the signature is verified, and the GitHub release waits
  for it.
- Beyond the review: a late "Re-run failed jobs" of an old release could have moved `latest` back to it,
  so the tags job refuses if a floating tag is at a newer version.
- The dry run's build has no tags either. It still prints the ones the version would get.
- Tried against a local registry (distribution 3.1.4) with the workflow's own steps, the pinned BuildKit,
  cosign 3.1.5 and a throwaway key: a final release, a failed signature, a failed verification, a stop
  halfway with a re-run, a conflicting version tag, a pre-release and a late re-run. Not covered there:
  keyless signing and writing to GHCR (1.0.0rc2 tests both), and moving `latest` in GHCR (1.0.0).

**2026-12-25: milestone 3, docs and config accuracy (F20)**
- Compose passes the settings by name only, without repeating the defaults, so that they can't drift and
  `OSV_USER_AGENT` keeps its computed default. A setting in the shell reaches the container too.
- An `environment` block on the api replaces the shared one completely, so `DATABASE_URL` is merged in
  again. It is still built from `POSTGRES_*`, because the one in `.env.example` points to `localhost`.
- The `/tmp` size stays 16 MiB. A much larger `MAX_UPLOAD_BYTES` needs a larger one, or uploads get a 503;
  `.env.example` and the README say so.
- `APP_NAME` and `DB_ECHO` aren't in `.env.example`: a label, and a debug switch.
- What happens to a scan when the client disconnects or the server stops was checked with a real uvicorn,
  PostgreSQL and a slow fake OSV. Only the description changed; the behaviour (F12) is fixed after 1.0.0.
- `/docs` now lists 400 for POST, and the 422 of GET as problem+json. The responses didn't change.

**2026-12-26: milestone 3, cached advisories dated in the future**
- A wrong record with a future `modified` stayed in the cache until that date: it counted as fresh, and
  the upsert refused every correction as older. Found while planning the threat model.
- Such a record is still used for the scan, because its finding must not be lost, but isn't cached. Rows
  that already have one repair themselves at the next scan that needs them, without a migration.
- "Now" is one value of the app's clock per scan, with no tolerance. If the clock is behind, new records
  are fetched again until it catches up.
- A record that OSV changes while a scan is running can be in that scan's future. If another scan caches
  it meanwhile, this one can put its slightly older copy back. The next scan sees the newer listed date
  and fetches it again.
- Still trusted: a wrong record with a normal date, until OSV lists a newer one.

**2026-12-26: milestone 3, threat model and security policy**
- `docs/THREAT_MODEL.md` names a file or test for each protection. A risk without one is listed as open.
- `SECURITY.md`: GitHub private reporting only, fixes for the latest release only, a first reply within 7
  days and an assessment within 21, best effort. A documented risk is out of scope only if the report
  shows nothing worse than what is documented.
- Found while checking the claims, and only documented: `OSV_BASE_URL` accepts `http://` without a
  warning, and in Compose the API's database role is a superuser.
- `pkg@//TOKEN@host` is documented as not covered now and fixed after 1.0.0.

**2026-12-26: milestone 3, future `withdrawn`, several CVSS vectors, last known affected versions**
- Three findings of the review before 1.0.0rc2. Each reported something the advisory doesn't say.
- `withdrawn` after the scan's "now" hid a live advisory. It is now invalid: the finding is kept with the
  existing warning, and the record isn't cached. If the clock is behind, an advisory withdrawn a
  moment ago is reported until the clock catches up.
- A cached row with such a date is used as it is, not fetched again. It is replaced when OSV lists a
  newer `modified`.
- Of several vectors of one CVSS type only the first readable one counted. Now the highest does. V4 still
  goes before V3 and V2, also when its score is lower.
- An entry with `last_known_affected_version_range` never proves "no fix". That includes one with an older
  fix and a range that was opened again. The value isn't read, so a malformed one counts too.

**2026-12-26: milestone 3, local paths and `node_modules` as a whole segment**
- One line such as `.` or `pkgs/foo` made a whole `requirements.txt` a 422. It now gives the existing warning.
  The check still runs only on lines that aren't valid requirements, so none of those can be skipped.
- "Contains a separator" alone, as in pip, would also have hidden typing errors such as `foo>=1/2`. The
  narrower rule keeps them a 422. A real folder with such a name is one too, as before.
- `org/TOKEN@github.com/repo#egg=foo` was a 422 and would now be stored with the token. For lines that only
  the new rule accepts, everything before the last `@` is hidden. That can hide more than a token, for
  example in `pkgs/foo@v1#egg=foo`, but the package name stays.
- packaging 26.3 raises a `RecursionError` for a marker with hundreds of `(`. The 26.4 in `uv.lock` doesn't,
  but `pyproject.toml` allows both, so the parser handles it.
- `TOKEN@github.com/org/repo` is a valid requirement for pip (`name@url`), so it isn't skipped. The token is
  shown as the package name (after 1.0.0, finding 10).
- `my_node_modules/lodash`, a workspace, was reported as the public lodash, and what it declares wasn't
  checked. `@my_node_modules/lodash` lost its scope. Both compared text instead of path segments.

**2026-12-26: 1.0.0rc2 released and verified**
- Tagged on `8766fdf`; every job of the release workflow passed, including signing, then tagging (F14). The
  digest is `sha256:f354e4f2fe8b13f0382b38efb87783ae2cac328eb8e78257f849a229bc19abfe`.
- Verified from outside CI, with the public image: the signature, whose certificate names the tag `v1.0.0rc2`; the
  provenance, which names that commit; the SBOM (131 packages); the migrations; and scans with the real OSV.
- Only the tag `1.0.0rc2` was added. `latest` doesn't exist yet; 1.0.0 creates it.
- No code fix was needed, so there is no 1.0.0rc3. Documented with 1.0.0 instead: the cut-off label
  `(git+)` (in the list after 1.0.0), and findings for fixed versions when an OSV range has no end (README,
  Limitations; `xlsx` 0.20.3).

**2026-12-27: 1.0.0 prepared**
- Only the version, the changelog and docs change after 1.0.0rc2.
- The `[1.0.0]` section describes v1 instead of listing changes (review decision).
- The README's `cosign verify` accepts any `v*` tag, so it now also shows how to check one exact version.
- The README also explains how to run a published image, its platform and its tags. These commands were tested
  with the 1.0.0rc2 image.
