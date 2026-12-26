# Threat model

What this project protects, against whom, and what is still open. Each protection names the code or test
that proves it. To report a problem, see [SECURITY.md](../SECURITY.md).

**Supported setup:** Docker Compose on your own machine, or behind a proxy that adds authentication, TLS
and request limits. The API must not be reachable from the internet as is.

## What we protect

- **Correct reports.** A vulnerable package must never look clean.
- **Uploads:** private package names, and credentials in URLs.
- **Availability** of the API and its database.
- **Release images** and the identity that signs them.

## Who could attack

- Someone who can send requests to the API, or who wrote a manifest that someone else scans.
- A website open in the browser of someone who runs the API locally.
- OSV.dev, an advisory author, or someone on the network between the API and OSV.dev.
- A compromised dependency, GitHub Action or build tool.
- Someone who gets write access to the repository or to GHCR.

## Trust boundaries

```mermaid
flowchart LR
    uploader([Uploader]) -->|1: manifest| api[API]
    api -->|2: SQL| db[(PostgreSQL)]
    api -->|3: names and versions| osv[(OSV.dev)]
    osv -->|3: advisories| api
    repo[Repository] -->|4: build and sign| ci[GitHub Actions]
    ci -->|5: signed image| ghcr[(GHCR)]
    ghcr -->|5: pull| user([User])
```

### 1. Uploader → API

| Threat | Protection | Proof | What remains |
|---|---|---|---|
| Oversized upload | Bytes are counted as they arrive; reading stops at the limit (413) | [test_middleware.py](../tests/unit/test_middleware.py), `docker-smoke` in [ci.yml](../.github/workflows/ci.yml) | Slow uploads ([open risks](#open-risks)) |
| Small upload that is slow to parse or gives a huge report | Limits on entries, line length, warnings, dependencies, matches and findings | [test_parse_limits.py](../tests/integration/test_parse_limits.py), [test_findings_limit.py](../tests/integration/test_findings_limit.py), [test_osv_match_limit.py](../tests/unit/clients/test_osv_match_limit.py) | Many requests at once |
| Uploads fill `/tmp` | Files are closed before parsing; a full `/tmp` gives a 503 and the API recovers | [test_upload_storage.py](../tests/integration/test_upload_storage.py) | Slow uploads |
| Text that breaks the parser or the database | Rejected with 422, nothing is saved | [test_hostile_input.py](../tests/unit/parsers/test_hostile_input.py), [test_hostile_manifests.py](../tests/integration/test_hostile_manifests.py), [test_properties.py](../tests/unit/parsers/test_properties.py) | Parser bugs not found yet |
| A manifest hides a package | What can't be checked is reported as unverifiable, or gives a warning or an error | [test_properties.py](../tests/unit/parsers/test_properties.py), [test_npm_resolved.py](../tests/unit/parsers/test_npm_resolved.py), [test_npm_workspaces.py](../tests/unit/parsers/test_npm_workspaces.py) | Private packages are checked as the public one of the same name ([README](../README.md#limitations)) |
| URLs in a manifest make the API send requests (SSRF) | They are never fetched, and `-r` files are never opened. The only HTTP client is the one for OSV | [main.py](../app/main.py); [conftest.py](../tests/conftest.py) fails a test on any other request, and [test_credentials.py](../tests/integration/test_credentials.py) uploads such URLs | None known |
| Credentials in URLs are stored, returned or logged | Replaced with `***` first | [redact.py](../app/core/redact.py), [test_redact.py](../tests/unit/test_redact.py), [test_credentials.py](../tests/integration/test_credentials.py) | The forms that [aren't covered](../README.md#credentials-in-urls), and old scans (open risks) |
| Reading someone else's scan | Scan IDs are random UUIDs, and no endpoint lists them | [scan_service.py](../app/services/scan_service.py), [scans.py](../app/api/v1/scans.py) | Anyone who has the ID can read the scan |

### 2. API → PostgreSQL

| Threat | Protection | Proof | What remains |
|---|---|---|---|
| SQL injection | Every query is built by SQLAlchemy, which sends values separately from the SQL | [scan_repository.py](../app/repositories/scan_repository.py), [vuln_cache_repository.py](../app/repositories/vuln_cache_repository.py); ruff's `S` rules ([pyproject.toml](../pyproject.toml)) reject SQL built from strings | No test sends SQL on purpose |
| A database error shows uploaded text in a response or the API's log | Values are removed from the error | [session.py](../app/db/session.py), [test_cache_writes.py](../tests/integration/test_cache_writes.py), [test_logging.py](../tests/unit/test_logging.py) | PostgreSQL's own log |
| Direct access to the database | Its port is only open on `127.0.0.1` | [docker-compose.yml](../docker-compose.yml) | The default password is public (`vuln`), and data isn't encrypted on disk |
| The API process is taken over | See [below](#if-the-api-is-taken-over) | | |

### 3. API ↔ OSV.dev

| Threat | Protection | Proof | What remains |
|---|---|---|---|
| Answers changed or read on the way | HTTPS by default, with certificate checks that nothing in the code turns off. A redirect is an error | [config.py](../app/core/config.py), [main.py](../app/main.py), [osv.py](../app/clients/osv.py) | **`OSV_BASE_URL` also accepts `http://`, without a warning.** Then anyone on the way can read the package names and make every package look clean. No test covers HTTPS |
| An unreadable answer looks clean | The scan fails (502), or the finding is kept as `unknown` | [test_osv_responses.py (client)](../tests/unit/clients/test_osv_responses.py), [test_osv_responses.py (API)](../tests/integration/test_osv_responses.py) | A readable but wrong answer is believed |
| Huge or compressed answer | Size is limited while reading and unpacking | [test_osv_responses.py (client)](../tests/unit/clients/test_osv_responses.py) | None known |
| Wrong `withdrawn` or fix data hides a finding | An invalid or future `withdrawn` is ignored and the finding kept. Without proof of "no fix", the fix is unknown (`null`) | [test_advisory_fields.py](../tests/integration/test_advisory_fields.py) | Well-formed but wrong data is believed |
| A wrong record stays in the cache | It is replaced when OSV lists a newer date. Records dated in the future are never cached or trusted | [test_cache_dates.py](../tests/integration/test_cache_dates.py) | A wrong record with a normal date is trusted until OSV lists a newer one |

### 4. Repository → GitHub Actions

| Threat | Protection | Proof | What remains |
|---|---|---|---|
| Compromised action, image or build tool | Pinned by commit or digest; updates wait 7 days, except security updates | zizmor in [ci.yml](../.github/workflows/ci.yml), [check_build_pins.py](../scripts/check_build_pins.py), [check_uv_pin.py](../scripts/check_uv_pin.py), [dependabot.yml](../.github/dependabot.yml) | A bad version that we pin ourselves |
| A workflow has more rights than it needs | Read-only by default. Only one release job can sign | [release.yml](../.github/workflows/release.yml), [check_release_order.py](../scripts/check_release_order.py) | A compromised step in that job |

### 5. GitHub Actions → GHCR → user

| Threat | Protection | Proof | What remains |
|---|---|---|---|
| A tag points to an unsigned image | Tags are added only after the signature is verified | [test_check_release_order.py](../tests/unit/test_check_release_order.py), [test_publish_tags.py](../tests/unit/test_publish_tags.py) | A compromised maintainer account |
| The image is replaced in GHCR | It is signed, with provenance and an SBOM | [release.yml](../.github/workflows/release.yml) | Only helps users who [verify it](../README.md#releases) |

## If the API is taken over

The hardening in the [Dockerfile](../Dockerfile) and [docker-compose.yml](../docker-compose.yml) limits
the damage, but doesn't protect the data.

- **An attacker can't** change the code or the root filesystem, become root through a setuid program, or
  use Linux capabilities. The process runs as uid 10001, which CI checks (`docker-smoke`); no test checks
  the other settings.
- **An attacker still can** read and change every scan and cached advisory, because the process has the
  database password. In Compose that database role is a superuser, so it controls the whole database
  server. They can also connect to other machines, and use all memory and CPU: no limits are set.
- **Without Compose,** only the unprivileged user and the root-owned code remain. The read-only
  filesystem and the dropped capabilities are Compose settings.

## Open risks

**Planned after 1.0.0**

- **A scan can stay `pending` (F12).** This happens if the server stops during a scan. A client that
  disconnects doesn't stop its scan either ([PLAN.md](PLAN.md#request-flow)). A `pending` scan has no
  summary, so it doesn't look clean.
- **The weekly scan of our own dependencies passes on an empty report (F19).** `self_scan_problems` in
  [live_check.py](../scripts/live_check.py) doesn't check that any package was scanned.
- **`pkg@//TOKEN@host` and `TOKEN@host/path` show the token** in the report, and it is stored
  ([README](../README.md#credentials-in-urls)).

**Accepted for now**

- **No authentication or rate limiting.** Anyone who can reach the API can use it.
- **Slow uploads can fill `/tmp`.** The API has no time limit for receiving an upload, and `/tmp` has
  16 MiB in Compose, so about eight stalled 2 MiB uploads are enough. New large uploads then get a 503. A
  proxy that buffers requests prevents this.
- **Private package names and versions are sent to OSV.dev** if the version is pinned
  ([osv.py](../app/clients/osv.py)).
- **Scans saved before 1.0.0rc2 can contain credentials.** The README says
  [how to delete them](../README.md#credentials-in-urls).
- **Scans are never deleted.** There is no endpoint or job for it
  ([scans.py](../app/api/v1/scans.py)), so the database keeps growing.
- **Any website can start scans on a local API.** A browser can send the upload form to `localhost`, and
  the `Host` header isn't checked either ([main.py](../app/main.py)). To read a scan, the site would also
  need its ID.
- **`/docs` loads scripts from a public CDN** without an integrity check. That is FastAPI's default, which
  [main.py](../app/main.py) doesn't change.
- **An unexpected error before a scan is saved is logged with its message,** which could quote uploaded
  text ([errors.py](../app/core/errors.py), [test_errors.py](../tests/unit/test_errors.py)). Failed
  queries, and errors after that point, are logged without it.
- **Releases need no second person.** One maintainer can merge to `main` and push a release tag. The
  [repository rules](https://github.com/sumeetkumar10/vuln-scanner-api/rules) require a pull request and
  passing checks, but no approval.
