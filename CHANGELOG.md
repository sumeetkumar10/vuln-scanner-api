# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Version
numbers follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (MAJOR.MINOR.PATCH),
written as [PEP 440](https://peps.python.org/pep-0440/) versions so that a release tag is
exactly `v` + the version in `pyproject.toml` (a pre-release is tagged like `v1.1.0rc1`).

## [Unreleased]

## [1.0.0] - 2026-12-27

The first stable release: a REST API that checks the dependencies of Python and npm projects for known
vulnerabilities. To start it, see the [quick start](https://github.com/sumeetkumar10/vuln-scanner-api#quick-start).

### What it does

- Scans an uploaded `requirements.txt`, `package.json` or `package-lock.json` (v2/v3) against
  [OSV.dev](https://osv.dev), and returns a report for each package. Scans are stored in PostgreSQL, and
  a saved report doesn't change when an advisory does.
- Rates each finding from its CVSS vector (v4, v3 or v2) or the advisory's own label, and suggests a
  version to upgrade to. An issue published by several databases counts once.
- Says what it doesn't know. A dependency without an exact version is listed as unverifiable, with the
  reason. A finding without details has severity `unknown`, and `fix_available` is `null` if the
  advisory doesn't show whether there is a fix.
- Runs with Docker Compose. The container image is for `linux/amd64`.

### Limits

- **No authentication or rate limiting:** don't expose the API to the internet as it is.
- PyPI and npm only. Indirect dependencies are found only if the uploaded file lists them,
  as `package-lock.json` does.
- A suggested version can still be affected by another advisory or range, so scan again after upgrading.
- A version that is already fixed can still get a finding, if the advisory doesn't say where the affected
  range ends.
- Private packages are checked as the public package of the same name, and pinned names and versions are
  sent to OSV.dev.
- A scan runs inside the request. If the server stops meanwhile, the scan can stay `pending`.

The README has the [full list](https://github.com/sumeetkumar10/vuln-scanner-api#limitations).

### Security

- Uploads, parsing, OSV responses and the size of a report are limited, so that one small request can't
  block the API.
- Credentials in uploaded URLs are replaced with `***` before anything is stored, returned or logged. A
  [few forms](https://github.com/sumeetkumar10/vuln-scanner-api#credentials-in-urls) aren't covered yet.
- The container runs as an unprivileged user. In Compose it also has a read-only filesystem and no Linux
  capabilities.
- Release images are signed with cosign and have SLSA provenance and an SBOM. See
  [how to verify one](https://github.com/sumeetkumar10/vuln-scanner-api#releases).
- The [threat model](https://github.com/sumeetkumar10/vuln-scanner-api/blob/main/docs/THREAT_MODEL.md) lists the
  protections and the open risks. Report a vulnerability as described in the
  [security policy](https://github.com/sumeetkumar10/vuln-scanner-api/blob/main/SECURITY.md).

The application code is the same as in 1.0.0rc2. For the changes during the candidates, see
[1.0.0rc2](https://github.com/sumeetkumar10/vuln-scanner-api/blob/main/CHANGELOG.md#100rc2---2026-12-26) and
[1.0.0rc1](https://github.com/sumeetkumar10/vuln-scanner-api/blob/main/CHANGELOG.md#100rc1---2026-12-22).

## [1.0.0rc2] - 2026-12-26

### Added

- `docs/THREAT_MODEL.md` lists the threats, the protections with their proof, and the open risks.
  `SECURITY.md` explains how to report a vulnerability privately. The README now also lists
  `pkg@//TOKEN@host` and `TOKEN@github.com/org/repo` as forms in which a token isn't hidden.

### Fixed

- A comment line ending in a backslash in `requirements.txt` no longer hides the dependency on the
  next line, which was missing from the report without a warning. Comment lines now never continue,
  as in pip.
- Options in `requirements.txt` no longer drop dependencies without a warning. `-rbase.txt`,
  `--pre -r base.txt`, `-egit+...#egg=name`, shortened long options and options after a requirement
  are now recognised as in pip, and any option not known to be harmless gives a warning that shows
  only its name.
- PyPI versions with a local part, such as `torch==2.6.0+cu118`, no longer miss advisories whose
  last affected version is `2.6.0`. They are now looked up as their public version; the report
  still shows the version as written.
- `package-lock.json` entries are no longer dropped without a warning. Local folders
  (`file:vendor/lodash`), entries without a version, and dependencies that are declared but not
  installed are now reported as unverifiable; the project's own workspaces are still left out. An
  entry that isn't an object is rejected with 422. A warning says when some workspaces couldn't be
  identified, so their declared dependencies weren't checked.
- A `package-lock.json` sent as `package.json` no longer looks like a clean scan with 0 packages. It
  is rejected with 422 and a message saying how to submit it.
- A manifest with no dependencies, such as `{}` or an empty `requirements.txt`, now gets a warning
  that nothing was checked. The scan still completes.
- `package-lock.json` entries whose `resolved` URL isn't the expected npm registry tarball are no
  longer reported as if they were. They are still checked against OSV, but the scan has a warning
  when the URL is for a different package or version, and another when it points to a private
  registry, a tarball or any other source.
- Hostile manifests no longer cause a plain-text 500. Deeply nested JSON, huge numbers, NUL
  characters, lone surrogates, package names over 300 characters, and versions or upload file names
  over 255 characters are rejected with 422, and no scan is saved.
- Any other unexpected error is now a generic `application/problem+json` 500, with the traceback in
  the log only. Error messages no longer echo long input in full.
- Different spellings of one PyPI version, such as `1`, `1.0` and `v1`, are no longer reported as
  separate packages. The report keeps the first spelling. Local versions stay separate.
- Concurrent scans that cache the same advisories no longer deadlock in PostgreSQL, which failed one of
  them with a 500. If the advisories can't be cached for another reason, the scan now completes anyway
  and logs a warning.
- Uploads no longer stay in `/tmp` until their scan is done. In Compose, eight 2 MB uploads waiting on
  OSV filled it, and further uploads were refused with a 400. All files of the form are now closed
  before parsing, including ones under other field names.
- If temporary storage is full while an upload is being received, the response is a 503 with
  `Retry-After` instead of a 400.
- An unexpected OSV response no longer looks like a clean result or fails the scan with a 500:
  - An item in OSV's list of matches that has no `vulns` but something else, such as an error, was read
    as "no vulnerabilities". It now fails the scan with a 502, and so does an empty `vulns` next to an
    unknown key, or an advisory ID that can't be stored.
  - An advisory that can't be read (invalid JSON, a different ID, text PostgreSQL can't store) is
    reported with severity `unknown` and a warning, instead of failing the scan. It isn't cached.
  - A fixed version with thousands of digits, or a malformed range type, no longer fails the scan.
- If PostgreSQL refuses to cache an advisory, the scan's other advisories are still cached. A cached
  advisory whose ID doesn't match is fetched again.
- A scan that runs out of time (`OSV_TOTAL_TIMEOUT`) keeps the advisories it has fetched in the cache, so
  a retry gets further. Before, nothing was cached until all of them were fetched.
- A wrong advisory with a `modified` date in the future no longer stays in the cache after OSV corrects it.
  Such a record is used for the scan but not cached, and one that is already cached is fetched again and
  replaced. No migration is needed.
- An advisory with an invalid `withdrawn` value, such as `"false"`, is no longer left out of the report.
  Only a timestamp with a timezone counts as withdrawn. Otherwise the finding is kept, with a warning.
  A `withdrawn` date in the future doesn't count either, and such an advisory isn't cached.
- An advisory with several CVSS vectors of the same version is scored with the highest one. Before, the
  first one counted, so a critical advisory could be reported as low.
- `fix_available` is `false` ("no fix") only if every version range of the advisory proves it. It is now
  `null` (unknown) if there is no newer fixed version and the advisory has a last affected version
  (`last_affected`, or `last_known_affected_version_range` in GitHub advisories), a
  range of Git commits or a `limit`, or if its ranges are missing or malformed. Reports of earlier
  scans keep their value.
- Git and file sources in `package-lock.json` are recognised whatever the case of the URL scheme.
- A local path such as `.`, `.[dev]`, `pkgs/foo` or `vendor/foo-1.0.tar.bz2` in `requirements.txt` no longer
  makes the whole file a 422. The line is skipped with a warning, as other paths already were.
- In `package-lock.json`, a workspace in a folder such as `my_node_modules/` is no longer reported as the
  public package with its name, and a scope such as `@my_node_modules` is no longer cut off.
- Docker Compose now passes the settings in `.env` or the shell to the API. Before, all of them except
  the database credentials and `API_PORT` were ignored. `DATABASE_URL` is still built from `POSTGRES_*`.
  Check your `.env`: values that had no effect until now do.
- A `package.json` sent as `package-lock.json` gets a message that says how to submit it, instead of the
  advice to regenerate it with a newer npm. It is still a 422.
- The README now explains what the results mean for packages from a private or custom index: they are checked
  as the public PyPI or npm package of the same name.

### Security

- A long run of whitespace in a `requirements.txt` line no longer blocks the API: comment and
  option stripping took quadratic time (denial of service with one small upload).
- Credentials in uploaded URLs are no longer stored, returned or logged. `https://user:password@host`
  and `https://TOKEN@host` become `https://***@host`, and query strings become `?***`, in `raw_spec`,
  `unverifiable_reason`, warnings and error messages. Results don't change. A few unusual forms aren't
  hidden yet, see "Not covered" in the [README](https://github.com/sumeetkumar10/vuln-scanner-api#credentials-in-urls).
  **Scans saved by earlier versions keep the original text:** if you uploaded manifests with credentials
  in URLs, delete those scans and rotate the credentials. There is no migration.
- The `Location` header of a new scan is a relative path (`/api/v1/scans/{id}`) and no longer uses the
  `Host` header of the request. For the same reason, a URL with a trailing slash is now a 404 instead
  of a redirect.
- A small upload can no longer block the API for seconds or create a huge report:
  - A manifest with more than 30,000 entries is rejected with 413 while it is being parsed. Entries
    are counted before deduplication (`MAX_MANIFEST_ENTRIES`).
  - A `requirements.txt` line longer than 32,768 characters, with continuation lines joined, is
    rejected with 422 (`MAX_REQUIREMENT_LINE_LENGTH`).
  - A scan stores up to 100 warnings (`MAX_WARNINGS_PER_SCAN`), then `N more warnings not shown`.
    Warnings about the whole scan are always kept. Uploaded text shown in a warning is cut at 200
    characters, and the withdrawn-advisories warning lists up to 50 IDs.
  - Many wildcard specifiers on one line no longer take quadratic time.
  - Manifests are parsed in a worker thread, so other requests are answered meanwhile.
- A failed database query no longer writes uploaded text (which can include credentials in URLs) or
  advisory texts to the application log. The log of a failed scan has the traceback and the error types,
  without the messages.
- A small upload can no longer create hundreds of thousands of findings:
  - A scan with more than 10,000 findings (`MAX_FINDINGS_PER_SCAN`) fails with 413 and is saved as
    `failed` with the reason. Findings are never left out of a report.
  - A scan also stops when OSV lists more than three times that many matches between packages and
    advisories, before any details are fetched.
  - Findings and reports are calculated in worker threads, so other requests are answered meanwhile.
- The size of each OSV response is limited while it is read, after decompression: 8 MiB for a list of
  matches (`OSV_MAX_BATCH_BYTES`) and 2 MiB for an advisory (`OSV_MAX_ADVISORY_BYTES`). A small
  compressed response can no longer fill the memory.
- A scan that matches many advisories no longer keeps them all in memory. The largest possible one
  (30,000 different advisories) now needs about 140 MB instead of 570 MB. Reports are unchanged.
- Release builds no longer run third-party code that isn't pinned. The Python build backend is now the
  one inside the pinned uv instead of the newest hatchling from PyPI, and BuildKit and the SBOM
  generator are pinned by version and digest. No separate Dockerfile frontend is pulled. CI checks
  these pins.
- Image tags, `latest` included, are now added only after the image is signed and verified. Before, they
  moved first, so a failed signature would have left them on an unsigned image. A version tag that exists
  with another digest is never overwritten, and the GitHub release is created last.

## [1.0.0rc1] - 2026-12-22

### Added

- `POST /api/v1/scans` scans an uploaded `requirements.txt`, `package.json` or
  `package-lock.json` (v2/v3) against [OSV.dev](https://osv.dev) and returns a per-package
  report; `GET /api/v1/scans/{id}` returns the same report byte for byte.
- Dependencies without an exact pin (ranges, wildcards, bare names, git/URL/file sources)
  are reported as unverifiable with a reason and are never sent to OSV.
- Severity from the package's `affected[].severity`, then CVSS v4 / v3.x / v2 vectors, then
  the advisory's own label, otherwise `unknown`. Counts per severity, including `none`.
- Findings are deduplicated per package by alias group (GHSA / PYSEC / CVE); the kept
  finding has the highest severity and the union of the group's fixed versions.
- Fix information per finding (`recommended_fix`, tri-state `fix_available`) and per package
  (`recommended_version`, `major_upgrade`, `unresolved_findings`), with npm's 0.x caret rule.
- Scans, findings and parser warnings are stored in PostgreSQL 16 (SQLAlchemy 2.0 async,
  Alembic migrations); severity and fixes are copied onto findings so past reports stay
  reproducible.
- OSV records are cached in PostgreSQL and checked against OSV's `modified` timestamp.
- OSV client with retries, jittered backoff, `Retry-After`, querybatch pagination, bounded
  concurrency and one overall deadline per scan (`OSV_TOTAL_TIMEOUT`).
- Errors as `application/problem+json`; configuration through environment variables.
- Docker image and Docker Compose stack, with migrations in a one-shot container.
- Release tooling: this changelog, `scripts/release_check.py` (the tag must match
  `pyproject.toml`), and a tag-triggered workflow that publishes the image to GHCR with
  provenance and an SBOM, signs it keyless with cosign and creates a GitHub release.

### Security

- A finding whose advisory details can't be fetched is kept with severity `unknown`, never
  dropped; withdrawn advisories are skipped and listed in a warning.
- Request bodies are limited by `Content-Length` and, for chunked uploads, by counting
  bytes as they arrive; scans are capped at 5000 dependencies.
- The container runs as an unprivileged user (uid 10001) with code owned by root; in
  Compose it has a read-only root filesystem, all capabilities dropped and
  `no-new-privileges`. Base images are pinned by digest.
- Tests never touch the network; OSV fixtures are frozen snapshots.
- Security CI: ruff `S` rules, zizmor, hadolint, a coverage gate, a Trivy image scan
  (SARIF to code scanning; fails on fixable HIGH/CRITICAL), OpenSSF Scorecard, and a weekly
  self-scan of our own dependencies plus a live-OSV canary. Workflows start from read-only
  permissions; actions are pinned by SHA; Dependabot waits 7 days before version updates.
- uv is pinned to one version in the image and in CI, and CI installs it only with a
  verified SHA-256 checksum.
- Production code no longer relies on `assert` for invariants (stripped by `python -O`).

[Unreleased]: https://github.com/sumeetkumar10/vuln-scanner-api/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/sumeetkumar10/vuln-scanner-api/compare/v1.0.0rc2...v1.0.0
[1.0.0rc2]: https://github.com/sumeetkumar10/vuln-scanner-api/compare/v1.0.0rc1...v1.0.0rc2
[1.0.0rc1]: https://github.com/sumeetkumar10/vuln-scanner-api/releases/tag/v1.0.0rc1
