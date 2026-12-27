# vuln-scanner-api

[![CI](https://github.com/sumeetkumar10/vuln-scanner-api/actions/workflows/ci.yml/badge.svg)](https://github.com/sumeetkumar10/vuln-scanner-api/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/sumeetkumar10/vuln-scanner-api/badge)](https://scorecard.dev/viewer/?uri=github.com/sumeetkumar10/vuln-scanner-api)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A REST API that scans dependency manifests for known vulnerabilities. Upload a
`requirements.txt`, `package.json` or `package-lock.json` (v2/v3). The service looks up every
pinned dependency in [OSV.dev](https://osv.dev), scores each advisory from its CVSS vector,
saves the scan in PostgreSQL and returns a report for each package, including which version
to upgrade to.

## Why

Most dependency scanners answer "is anything vulnerable?". This one also aims to make the
answer **trustworthy** for a security tool:

- It never reports a package as clean just because something went wrong.
- It never guesses an installed version.
- It never counts the same issue twice because two databases published it.
- An old report stays the same even after the advisory behind it changes.

The [design decisions](#key-design-decisions) below explain how.

## Quick start

Requirements: Docker with Compose v2.

```bash
git clone https://github.com/sumeetkumar10/vuln-scanner-api.git
cd vuln-scanner-api
docker compose up --build
```

Compose starts PostgreSQL 16, applies the database migrations in a one-shot `migrate`
container, and then starts the API on <http://localhost:8000>.

- Interactive API docs (OpenAPI / Swagger UI): <http://localhost:8000/docs>
- Health check: <http://localhost:8000/healthz>

> **Note:** the default Postgres credentials (`vuln` / `vuln`) are for **local use only**.
> Set `POSTGRES_USER`, `POSTGRES_PASSWORD` and `POSTGRES_DB` (see
> [.env.example](.env.example)) for anything else. Compose binds both ports to `127.0.0.1`.
> If port 8000 is taken, set `API_PORT`.

If the migration stops with `No 'script_location' key found`, the container's user has no permission to read
your clone (umask 027 or 077). Run `chmod -R go+rX app alembic alembic.ini`, then start it again with `--build`.

To run a published image instead of building one, see [Releases](#releases).

### Development without Docker for the app

Requirements: [uv](https://docs.astral.sh/uv/), and Docker for PostgreSQL. Port 5432 must be free.

```bash
uv sync
docker compose up -d db          # Postgres only
uv run alembic upgrade head
uv run uvicorn app.main:app --reload
```

## Example

Scan the sample manifest in this repo:

```bash
curl -F file=@tests/fixtures/manifests/requirements.txt http://localhost:8000/api/v1/scans
```

The response is `201 Created`, with a `Location` header pointing to
`GET /api/v1/scans/{id}`, which returns the same report. Pass `-F format=requirements.txt`
to override format detection.

Real output from 2026-12-21, trimmed to 2 of 13 packages, 1 of the 3 `requests` findings and
1 of the 3 warnings:

```json
{
  "id": "0bf9e3e7-1cb3-4547-a72c-134a7280d008",
  "status": "completed",
  "error": null,
  "filename": "requirements.txt",
  "format": "requirements.txt",
  "ecosystem": "PyPI",
  "created_at": "2026-12-21T04:17:10.473870Z",
  "completed_at": "2026-12-21T04:17:15.684451Z",
  "warnings": [
    "line 3: skipped include 'base.txt' (only the uploaded file is scanned)"
  ],
  "summary": {
    "total_packages": 13,
    "vulnerable_packages": 3,
    "unverifiable_packages": 7,
    "findings_by_severity": {
      "critical": 4, "high": 22, "medium": 29, "low": 8, "none": 0, "unknown": 0
    }
  },
  "packages": [
    {
      "name": "requests",
      "version": "2.31.0",
      "raw_spec": "requests==2.31.0",
      "pin_status": "pinned",
      "unverifiable_reason": null,
      "is_dev": false,
      "recommended_version": "2.33.0",
      "major_upgrade": false,
      "unresolved_findings": 0,
      "findings": [
        {
          "id": "GHSA-9hjg-9r4m-mvj7",
          "aliases": ["CVE-2024-47081", "PYSEC-2026-1872"],
          "summary": "Requests vulnerable to .netrc credentials leak via malicious URLs",
          "severity": "medium",
          "severity_source": "cvss",
          "cvss_score": 5.3,
          "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
          "cvss_version": "3.1",
          "fixed_versions": ["2.32.4"],
          "last_affected": [],
          "recommended_fix": "2.32.4",
          "fix_available": true,
          "major_upgrade": false,
          "url": "https://osv.dev/vulnerability/GHSA-9hjg-9r4m-mvj7"
        }
      ]
    },
    {
      "name": "celery",
      "version": null,
      "raw_spec": "celery>=5.3",
      "pin_status": "unverifiable",
      "unverifiable_reason": "version range >=5.3",
      "is_dev": false,
      "recommended_version": null,
      "major_upgrade": null,
      "unresolved_findings": 0,
      "findings": []
    }
  ]
}
```

Advisory data comes from OSV.dev, in this case from the
[GitHub Advisory Database](https://github.com/github/advisory-database) (CC-BY 4.0).
Running the same scan later will give different results as advisories are published.

### Reading the report

| Field | Meaning |
|---|---|
| `fix_available` | `true`: a fixed version newer than yours exists. `false`: the advisory's version ranges show that there is none. `null`: **unknown**. See [`fix_available`](#fix_available). |
| `recommended_fix` | The smallest fixed version above the installed one. Stable releases are preferred. It **can still be affected** by another range or another copy of the same advisory (see [Limitations](#limitations)). |
| `recommended_version` | Per package: the highest `recommended_fix` among findings with `fix_available: true`. It **can still be affected** too, so it is not a promise that the package is clean afterwards (see [Limitations](#limitations)). |
| `unresolved_findings` | Findings that upgrading to `recommended_version` does not address (`fix_available` false or null). |
| `major_upgrade` | The upgrade crosses a breaking-version boundary. PyPI uses the epoch plus the first release number. npm uses the caret rule, so `0.1.x → 0.2.0` counts as major. |
| `summary` | `null` (with `packages: []`) unless `status` is `completed`, so a failed scan can never look clean. |

#### `fix_available`

| Value | Meaning | What to do |
|---|---|---|
| `true` | A fixed version newer than yours exists. | Upgrade to `recommended_fix`. |
| `false` | Every version range in the advisory could be read, and none has a fixed version above yours. | Upgrading doesn't help yet. Look for a workaround or a replacement. |
| `null` | Unknown: the advisory doesn't prove either. | Open the finding's `url`, and don't treat it as "no fix". |

The value is `null` when no newer fixed version is known and any of these is true:

- The advisory gives the last affected version (`last_affected`, or GitHub's
  `last_known_affected_version_range`). Later versions may be safe.
- It has a range of Git commits, which the scanner can't compare with versions.
- Its ranges are missing or malformed, end in a `limit`, or it has only a list of affected versions.
- A version can't be compared, or the advisory's details are unavailable.

When several databases publish the same issue, the finding has `true` if any copy has it, and `false`
only if all copies do.

In code, compare with `false` explicitly: `if not fix_available` would treat unknown as "no fix".

### Errors

All errors are `application/problem+json` ([RFC 7807](https://www.rfc-editor.org/rfc/rfc7807)).

| Status | When |
|---|---|
| 400 | The body can't be read as a multipart form: it is malformed or has no boundary, has more than 1,000 files or fields, or a form field over 1 MiB |
| 413 | Request body over the upload limit (2 MiB + 64 KiB for the multipart wrapping), more than 30,000 manifest entries (see [Limits on size](#limits-on-size)), more than 5000 dependencies, or more than 10,000 findings. With too many findings the scan is saved as `failed`, and the body carries `scan_id`. |
| 415 | Unknown manifest format |
| 422 | Malformed or undecodable manifest, `package-lock.json` v1, a `package-lock.json` sent as `package.json`, a `requirements.txt` line over 32,768 characters, text or a file name that can't be stored or is too long (see [Limits on text](#limits-on-text)), or an invalid request |
| 404 | Unknown scan id or path. A path with a trailing slash is unknown too. |
| 405 | Method not supported by the path; the `Allow` header lists the ones that are |
| 502 | OSV unreachable or too slow, or its list of matching advisories can't be read. The scan is saved as `failed`, and the body carries `scan_id`. |
| 503 | The temporary storage for uploads is full. Nothing was saved; try again after `Retry-After` seconds. |
| 500 | Unexpected error. If the scan was already saved, it is `failed` and the body carries `scan_id`. The details are only in the server log. |

#### Limits on size

A small upload can hold hundreds of thousands of entries, so parsing stops at these limits:

- **30,000 entries**, counted before duplicates are removed (413).
  - `requirements.txt`: each requirement and each option, such as one `--hash`. Every `,`, `(`,
    `and` and `or` in a requirement counts as one more, because long extras, version lists and
    markers are slow to parse.
  - `package.json`: each dependency.
  - `package-lock.json`: each entry in `packages`, plus the dependencies that the project and its
    workspaces declare.
- **32,768 characters in one `requirements.txt` line**, with continuation lines joined and without
  the comment (422). That is room for about 380 `--hash` values.
- **100 warnings per scan.** The rest are only counted, in a last line `N more warnings not shown`.
  Warnings about the whole scan, such as "nothing was checked", are always kept. Uploaded text shown
  in a warning is cut at 200 characters.

A small manifest can also match a huge number of advisories. A scan over one of these limits fails
with 413 and is saved as `failed` with the reason; the report never leaves findings out.

- **10,000 findings**, counted after duplicate advisories are merged.
- **30,000 matches between packages and advisory IDs**, counted as soon as OSV has listed them and
  before any advisory details are fetched. This is always three times the findings limit, because one
  finding can come from several IDs (GHSA and PYSEC) and withdrawn advisories are listed too.

All of them can be changed (see [Configuration](#configuration)).

#### Limits on text

- Package names can have up to 300 characters, versions 255 and the upload's file name 255. Longer
  ones are rejected, never cut.
- A NUL character or a lone surrogate in a file name or in anything else that would be stored is
  rejected too, because PostgreSQL can't store it.
- JSON that is nested too deeply, or has a number with thousands of digits, is rejected.

#### Credentials in URLs

Private packages are often written with a token in the URL. Such credentials are replaced before
anything is stored, returned or logged:

| Uploaded | Shown |
|---|---|
| `https://user:password@host/a.whl`, `https://TOKEN@host/a.whl` | `https://***@host/a.whl` |
| `https://host/a.whl?token=abc` | `https://host/a.whl?***` |
| `https://host/a.whl#egg=a&token=abc` | `https://host/a.whl#egg=a&***` |

- This covers `raw_spec`, `unverifiable_reason`, warnings and error messages. It doesn't change which
  packages are found or checked.
- A `git` user without a password (`ssh://git@github.com/org/repo`), `#egg=` names and commit
  references (`@v1.0`, `#main`) are kept.
- If it isn't clear where the user part ends, more is hidden, up to the whole rest of the text.
- In a local path such as `org/TOKEN@host/repo#egg=a` in `requirements.txt`, everything before the last
  `@` is hidden: `***@host/repo#egg=a`. Paths that start with a slash, `./` or `../`
  or end in `.whl`, `.zip` or `.tar.gz` are kept as they are.
- **Not covered:** a secret in the path of a URL (`https://host/TOKEN/a.whl`) or in place of a commit
  reference in a git URL (`git+https://host/a.git#TOKEN`), a token without a password after a single
  slash (`/TOKEN@host`, which looks like a path) or directly after a name and `@`
  (`pkg@//TOKEN@host`, to be fixed after 1.0.0), a token before a host without a scheme
  (`TOKEN@github.com/org/repo`, also to be fixed after 1.0.0; in `requirements.txt` the token is then
  read as the package name), and a URL written as a package name or as an exact
  version (`a===https://...`), because names and versions are reported and sent to OSV as they are.

**Scans saved by versions before 1.0.0rc2 keep the original text, including any credentials.** There is
no migration. If you uploaded manifests with credentials in URLs, delete those scans from the
database (`DELETE FROM scans WHERE id = '...'` also removes their packages and findings), and rotate
the credentials.

## Architecture

```mermaid
flowchart LR
    client([Client]) -->|multipart upload| mw[Body size limit<br/>middleware]
    mw --> router[Router<br/>api/v1/scans.py]
    router --> scan[ScanService]
    scan --> parsers[Parsers<br/>requirements.txt · package.json<br/>package-lock.json]
    scan --> osvsvc[OsvService]
    scan --> findings[Findings<br/>severity · fixes · alias dedupe]
    scan --> repo[(PostgreSQL<br/>scans · dependencies · findings)]
    osvsvc --> cache[(PostgreSQL<br/>OSV detail cache)]
    osvsvc --> osvclient[OsvClient<br/>retries · pagination · deadline]
    osvclient -->|querybatch + vulns| osv[(OSV.dev)]
```

The code is layered as **routers → services → repositories / clients**:

- **Routers** are thin. They contain no business logic and no database access.
- **Parsers and the OSV client** raise domain exceptions. Only
  [app/core/errors.py](app/core/errors.py) maps those exceptions to HTTP status codes.
- **ScanService** owns the transactions. A scan is saved as `pending` before OSV is queried,
  with no transaction held open while waiting on the network. It is then completed, or
  marked `failed` with a reason.

The full design, including the data model, request flow and every decision with its date,
is in **[docs/PLAN.md](docs/PLAN.md)**.

## Key design decisions

**Never under-report.**
- If an advisory ID comes back from OSV but its details don't exist (404) or can't be read, the
  finding is still reported with severity `unknown`. It is never dropped, and the other advisories
  aren't affected. Details that can't be read (invalid or oversized JSON, a different ID, text that
  PostgreSQL can't store) also give a warning and aren't cached.
- An answer that isn't clearly "no vulnerabilities" fails the scan, for example an error in place of
  a package's list of advisories.
- `fix_available` has three states, so "unknown" is never presented as "no fix". It is `false` only
  if every version range of the advisory proves it.
- A malformed field in one advisory is logged and treated as missing. It never fails the
  scan or hides the finding.
- Withdrawn advisories are skipped, and the report lists them in a warning. An advisory only counts as
  withdrawn with a valid timestamp that has a timezone and isn't after the start of the scan. With any
  other value, such as `"false"` or a date in 2099, the finding stays and the report has a warning.
- A manifest with no dependencies completes with a warning that nothing was checked, so it can't
  pass for a clean scan.

**Unverifiable dependencies are never guessed.**
- A dependency without an exact pin is reported as `unverifiable` with a reason, and is
  never sent to OSV. This covers ranges (`celery>=5.3`, `^4.17.0`), wildcards, bare names,
  and git, URL or file sources. The exception is tarball URLs in `package-lock.json` (below).
- In `package-lock.json`, a local folder that isn't one of the project's workspaces is reported as
  unverifiable, and so is a dependency that is declared but not installed.
- A `package-lock.json` entry with an exact version is still checked when its `resolved` URL isn't
  the npm registry tarball for that name and version, because dropping it could hide findings. The
  report then has a warning: either the URL is for a different package or version, or it points to
  another source. Warnings show hosts, names and versions, never full URLs.
- Different spellings of one PyPI version (`1`, `1.0`, `v1.0.0`) are one package, reported with the
  first spelling. Local versions such as `+cu118` and `+cpu` stay separate.
- Guessing "probably the latest version" would make the scanner report whatever happens to
  be true today, not what is actually installed.

**Alias-group deduplication.**
- The same issue often appears as a GHSA, a PYSEC and a CVE record. Records that share an
  alias are merged into one finding per package, so counts aren't inflated.
- The kept finding takes the highest severity and the union of the group's fixed versions.
  So a fix listed only in the PYSEC copy is still reported.

**Caching.**
- Full OSV records are cached in PostgreSQL, so the cache survives restarts and is shared
  between replicas.
- The batch query itself is never cached. It returns a `modified` date for each advisory, and a cached
  record is only used if its own date is at least as new and not in the future. Otherwise it is
  fetched again.
- So a changed advisory is picked up as soon as OSV lists it with a newer date. If OSV changes a record
  without a newer date, the cached copy stays in use.
- A record dated in the future is used for the scan but never cached, because it would look newer than
  any correction.
- If PostgreSQL refuses a record, only that one isn't cached.
- Advisories are cached in chunks while a scan runs. If a large scan runs out of time, what it has
  fetched so far stays cached, so trying again gets further.

**Reproducible reports.**
- Severity, CVSS data and fix information are copied onto each finding when the scan runs.
  An old report stays the same after the advisory changes upstream.
- `GET` rebuilds the report from the stored rows and returns exactly what `POST` returned.

**Severity scoring.** In order of preference:
1. the package-specific `affected[].severity`
2. the top-level CVSS vector (v4, then v3.x, then v2), scored with the `cvss` library
3. the advisory's own label (for example GHSA "MODERATE")
4. otherwise `unknown`

If there are several vectors of the same CVSS version, the highest score counts.

**Bounded resources.**
- Request bodies are limited by `Content-Length` and, for chunked uploads, by counting bytes
  as they arrive. Reading stops at the limit.
- Parsing stops at a limit on entries and on line length, and a scan stores a limited number of
  warnings (see [Limits on size](#limits-on-size)). Scans are capped at 5000 dependencies.
- A scan with too many findings fails instead of leaving some out. The limit is first checked before
  any advisory details are fetched.
- Manifests are parsed, and findings and reports calculated, in worker threads, so a slow scan holds
  up other requests less.
- An upload is removed from temporary storage and from memory as soon as it is read and parsed, so
  scans waiting on OSV don't use up `/tmp`.
- OSV calls run under one overall deadline, with retries, jittered backoff, `Retry-After`
  support and bounded concurrency.
- The size of each OSV response is limited while it is read and unpacked (8 MiB for a list of
  matches, 2 MiB for an advisory), so a compressed bomb is never unpacked in memory.
- Full advisories are only in memory 250 at a time; a scan keeps just the fields its report needs. The
  largest possible scan (30,000 different advisories) needs about 140 MB instead of 570 MB.

## Testing

```bash
uv run pytest                          # everything (integration tests need Postgres)
uv run pytest -m "not integration"     # unit tests only
uv run ruff check . && uv run ruff format --check . && uv run mypy app tests scripts
# search for parser bugs with random manifests (about half an hour)
uv run pytest tests/unit/parsers/test_properties.py --hypothesis-profile=long
```

- **No real network in tests.** An autouse [respx](https://lundberg.github.io/respx/)
  fixture fails any HTTP request that isn't mocked.
- **Frozen OSV fixtures.**
  - Real GHSA and PYSEC records were fetched once and committed. Their source, date and
    license are in [tests/fixtures/osv/README.md](tests/fixtures/osv/README.md).
  - Tests never refetch them.
  - Synthetic `SYNTH-*` records cover cases that real data doesn't, such as CVSS v2 only.
    Each one is documented.
- **Property tests for the parsers.** [Hypothesis](https://hypothesis.readthedocs.io/) writes
  realistic manifests with known contents and checks that no package is lost, that comments and
  unknown keys change nothing, that credentials never show, and that any upload gives a storable
  result or a 4xx. CI uses a fixed seed.
- **Integration tests against real PostgreSQL.** End-to-end tests run the real app, lifespan
  included, against Postgres, with a fake OSV built from the fixtures. They cover pagination,
  cache staleness, retries, deadlines, cancellation, 404 details, withdrawn advisories,
  alias merging, body limits, and POST/GET byte equality.
- **Migrations are tested** with an upgrade → downgrade → upgrade round trip plus
  `alembic check`.
- **CI** ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs on every pull request and
  every push to `main`: ruff, mypy (strict), the full test suite with coverage against the Compose
  Postgres service (the same pinned image as local runs), and a Docker Compose smoke test
  of the built image (health check, a scan, a chunked over-limit upload, non-root user, a
  setting passed through Compose).
- **Dependabot** proposes weekly updates for the Python dependencies, the Docker base images
  and the GitHub Actions, at least 7 days after each release (cooldown). Security updates don't
  wait.

### Security checks in CI

| Check | Where | Gate |
|---|---|---|
| ruff `S` (bandit rules) | `ci.yml` | any finding; no `assert` in production code |
| [zizmor](https://docs.zizmor.sh/) (GitHub Actions and Dependabot config) | `ci.yml` | any finding (offline audits) |
| [hadolint](https://github.com/hadolint/hadolint) (Dockerfile) | `ci.yml` | any finding |
| Coverage (line + branch) | `ci.yml` | below 96% |
| [Trivy](https://trivy.dev/) image scan | `image-scan.yml`: PRs, main, weekly | fixable HIGH/CRITICAL; all findings go to code scanning |
| [OpenSSF Scorecard](https://scorecard.dev/) | `scorecard.yml`: main, weekly | informational (badge above) |
| CodeQL | GitHub default setup | code scanning alerts |
| Self-scan + live-OSV canary | `live-osv.yml`: weekly | any runtime finding in our own dependencies; known PyYAML / Django advisories no longer reported |

Every workflow starts from read-only permissions, every action is pinned by commit SHA, and
tools that run as containers (hadolint, Trivy, BuildKit, the SBOM generator) are pinned by
digest. Trivy's cosign signature is verified before it runs. PR CI never calls OSV; only
`live-osv.yml` does.

## Container hardening

- Multi-stage build with [uv](https://docs.astral.sh/uv/). Base images are pinned by digest.
- The process runs as an unprivileged user (uid 10001). The code and virtualenv are owned
  by root, so the process can't modify them.
- In Compose, the API runs with a read-only root filesystem (plus a small `/tmp` tmpfs for
  upload spooling), all Linux capabilities dropped, `no-new-privileges`, and an init process.
- The image has a `HEALTHCHECK` and no `Server` header. Migrations run in a separate one-shot
  container, so the API starts only after they succeed.

## Releases

Every `v*` tag on `main` publishes a container image to the GitHub
Container Registry and creates a [GitHub release](https://github.com/sumeetkumar10/vuln-scanner-api/releases)
with the notes from [CHANGELOG.md](CHANGELOG.md). The release workflow is
[.github/workflows/release.yml](.github/workflows/release.yml).

The image is for `linux/amd64` only. To run it with the Compose file of this repository instead of
building it:

```bash
docker pull ghcr.io/sumeetkumar10/vuln-scanner-api:1.0.0
docker tag ghcr.io/sumeetkumar10/vuln-scanner-api:1.0.0 vuln-scanner-api:local
docker compose up --no-build
```

Without Compose, it needs a PostgreSQL 16 database in `DATABASE_URL`
(`postgresql+asyncpg://user:password@host:5432/database`). Run the image once with the command
`alembic upgrade head`, then without a command to start the API on port 8000.

| Tag | Points to |
|---|---|
| `1.0.0` | Exactly this release; it never moves |
| `1.0`, `1` | The newest 1.0.x and the newest 1.x release |
| `latest` | The newest stable release, never a release candidate |

Use an exact version or a digest, so that an update never comes as a surprise.

Each image is signed keyless with [cosign](https://docs.sigstore.dev/) (the signing identity
is the release workflow itself), and carries a BuildKit SLSA provenance attestation and an
SPDX SBOM. Verify by digest (the digest is in the release notes) with cosign v3:

```bash
IMAGE=ghcr.io/sumeetkumar10/vuln-scanner-api@sha256:<digest>
cosign verify "$IMAGE" \
  --certificate-identity-regexp '^https://github\.com/sumeetkumar10/vuln-scanner-api/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
docker buildx imagetools inspect "$IMAGE" --format '{{ json .Provenance.SLSA }}'
docker buildx imagetools inspect "$IMAGE" --format '{{ json .SBOM.SPDX }}'
```

This `cosign verify` accepts any `v*` tag. It proves **who** signed the image (this repository's release
workflow), not **which version** it is: an older release passes too. To check one exact version, give the
full identity with its tag:

```bash
VERSION=1.0.0
cosign verify "$IMAGE" \
  --certificate-identity "https://github.com/sumeetkumar10/vuln-scanner-api/.github/workflows/release.yml@refs/tags/v$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

It fails if the image was signed for another version.

The version lives only in `pyproject.toml`; CI fails if `CHANGELOG.md` or `uv.lock`
disagree with it, and the release workflow refuses a tag that isn't `v` + that version.

## Security

- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): what the project protects, what proves it, and which
  risks are still open.
- [SECURITY.md](SECURITY.md): how to report a vulnerability privately.

## Limitations

- **Scans are synchronous.** The POST waits for OSV, which can take seconds for large
  lockfiles (bounded by `OSV_TOTAL_TIMEOUT`, 60 s by default). Scans are stored with a
  `status`, so a background worker can be added without changing the schema.
- **Run it behind a proxy with its own upload limit.** The app enforces its body limit
  itself, but a reverse proxy should reject oversized uploads first (for example nginx
  `client_max_body_size`) and handle TLS and slow clients. Many slow uploads at the same time can
  fill the API's `/tmp` (16 MiB in Compose); new uploads then get a 503 until some finish. A proxy
  that buffers requests, or limits them per client, prevents that.
- **`recommended_fix` and `recommended_version` can still be affected.** They come from the
  advisories' fixed versions and aren't checked against the affected ranges:
  - Another range of the same advisory can include the version. If one range is fixed in 1.5 and another
    affects 1.4 up to 1.8, 1.5 is recommended although it is still affected.
  - Another copy of the advisory can say more. If GHSA lists 1.5 as fixed and PYSEC 1.8, 1.5 is
    recommended. `fixed_versions` lists both.
  - Another advisory for the package can affect `recommended_version`.
  - Findings without a confirmed fix are counted in `unresolved_findings`, not hidden.
  - Scan again after upgrading.
- **A version that is already fixed can still get a finding.** Some advisories in OSV have a range that
  starts but never ends, so every later version counts as affected. For example, `xlsx` 0.20.3 gets
  GHSA-4r6h-8v6p-xvw6 and GHSA-5pgg-2g8v-p4x9, although they were fixed in 0.19.3 and 0.20.2. The finding is
  kept, because dropping it could hide a real one, and `fix_available` is `null`. Open its `url` to check.
- **Ecosystems:** PyPI and npm only. `package-lock.json` v1 is rejected; regenerate it with
  npm 7 or newer. Transitive dependencies are only seen through lockfiles.
- **npm workspaces** are recognised by plain paths, `*`, `?`, `**` and `!` in `workspaces`. With
  other patterns, such as `{apps,libs}/*`, or very large pattern lists, the project's own packages
  can show up as unverifiable and their declared dependencies aren't checked. The report then has
  a warning.
- **PyPI local versions are checked as their public version.** `torch==2.6.0+cu118` is looked
  up as `2.6.0`, so a vendor build that already contains a fix may still show the finding.
- **Packages from a private or custom index are checked as the public package.** OSV is asked about
  the name and version as if they came from PyPI or the npm registry. The scanner never contacts the
  index. This means:
  - A private package with the same name as a public one can get findings that aren't its own.
  - A private package that OSV doesn't know has 0 findings. That means "not known", not "safe".
  - For a plain mirror of PyPI or npm the results are correct.
  - The names and versions of private packages are sent to OSV.dev.
  - Only `package-lock.json` gives a warning, when a `resolved` URL points to another source.
    `--index-url`, `--extra-index-url` and `--find-links` in `requirements.txt` give none, and a
    `package.json` doesn't say which registry is used.
- **No authentication or rate limiting.** Don't expose the API publicly as is.
- **OSV data** is licensed per source database. See the
  [OSV data sources](https://google.github.io/osv.dev/data/).

## Roadmap

- Background scans (a queue and worker, with `202 Accepted` plus polling)
- Authentication and rate limiting
- CycloneDX SBOM input and output
- A GitHub Action that fails a build at a configurable severity (`fail_on`)
- `poetry.lock` and `uv.lock` support
- Range-verified `recommended_version`, checked against every finding's affected ranges

## Configuration

All settings are environment variables, read by
[app/core/config.py](app/core/config.py) (pydantic-settings). See
[.env.example](.env.example).

With Docker Compose, put them in `.env` or the shell, and run `docker compose up -d` again after a
change. A setting that isn't set keeps the default below. An empty value (`MAX_UPLOAD_BYTES=`) isn't
the same: it can stop the app from starting. `DATABASE_URL` is the exception: Compose builds it from
`POSTGRES_USER`, `POSTGRES_PASSWORD` and `POSTGRES_DB`.

The main ones:

| Variable | Default |
|---|---|
| `DATABASE_URL` | `postgresql+asyncpg://vuln:vuln@localhost:5432/vuln_scanner` |
| `OSV_BASE_URL` | `https://api.osv.dev` |
| `OSV_TOTAL_TIMEOUT` | `60` seconds per scan's OSV calls |
| `OSV_MAX_BATCH_BYTES` | `8388608` (8 MiB) per list of matches; over it the scan fails |
| `OSV_MAX_ADVISORY_BYTES` | `2097152` (2 MiB) per advisory; over it the finding is `unknown` |
| `MAX_UPLOAD_BYTES` | `2097152` (2 MiB). For a much larger value in Compose, also raise the `/tmp` size (`tmpfs`, 16 MiB) in `docker-compose.yml`, or large uploads get a 503 |
| `MAX_DEPENDENCIES_PER_SCAN` | `5000`, after deduplication |
| `MAX_MANIFEST_ENTRIES` | `30000`, before deduplication |
| `MAX_REQUIREMENT_LINE_LENGTH` | `32768` characters |
| `MAX_WARNINGS_PER_SCAN` | `100` |
| `MAX_FINDINGS_PER_SCAN` | `10000`; over it the scan fails |

## How this was built

I designed and built this project with Claude Code as a pair programmer. Each step began with
a written plan that I reviewed and refined, was built on its own branch, verified with ruff,
strict mypy and the full test suite, and merged by me through a reviewed PR. Design decisions
and trade-offs are documented in [docs/PLAN.md](docs/PLAN.md).

## License

[MIT](LICENSE). OSV advisory data keeps the license of its source database.
