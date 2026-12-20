# OSV test fixtures

Tests read these files offline. **No test fetches from OSV**: an autouse respx
fixture in `tests/conftest.py` fails any HTTP request that isn't mocked.

## Real records (`vulns/`, `querybatch/real_*.json`)

| | |
|---|---|
| Source | OSV.dev API, `https://api.osv.dev` (`POST /v1/querybatch`, `GET /v1/vulns/{id}`) |
| Fetched | 2026-12-20 (UTC) |
| Fetched by | `scripts/refresh_osv_fixtures.py` (run manually; never by tests or CI) |
| Changes | None to content. JSON is re-serialized with 2-space indentation. |

`querybatch/real_request.json` / `real_response.json` are the request and response
for requests 2.31.0 (PyPI), lodash 4.17.20 (npm), minimist 1.2.5 (npm) and
flask-login 0.6.2 (PyPI, no known vulnerabilities). Every ID in that response has
a record in `vulns/`. The script also fetches these records for specific cases:

| Record | Why it's included |
|---|---|
| GHSA-462w-v97r-4m45 | jinja2: CVSS v3 and v4 vectors; alias of PYSEC-2019-217 |
| PYSEC-2019-217 | jinja2: no `severity` at all |
| PYSEC-2026-1471 | jinja2: CVSS v4 vector only |
| PYSEC-2021-66 | jinja2: aliases include a non-OSV (SNYK) id |
| GHSA-27h2-hvpr-p74q | jsonwebtoken: `withdrawn` is set |
| GHSA-* / PYSEC-* pairs for requests | the same issue published by two databases (alias de-duplication) |

These records are point-in-time copies. Advisories change upstream, so tests
assert on the committed files, not on what OSV returns today.

### License and attribution

OSV.dev has no single license; each record keeps the license of the database it
comes from (see https://google.github.io/osv.dev/data/). The refresh script only
accepts IDs from these two sources:

- **GHSA-\*** records: [GitHub Advisory Database](https://github.com/github/advisory-database),
  licensed under [CC-BY 4.0](https://github.com/github/advisory-database/blob/main/LICENSE.md).
- **PYSEC-\*** records: [PyPA Advisory Database](https://github.com/pypa/advisory-database),
  licensed under [CC-BY 4.0](https://github.com/pypa/advisory-database/blob/main/LICENSE).

Changes made: re-serialized JSON formatting only (see above).

## Hand-written fixtures (`querybatch/synthetic_*.json`)

`synthetic_page1.json` / `synthetic_page2.json` are **hand-written**: they use
real IDs but made-up `modified` timestamps and page token. Pagination can't be
triggered on demand against the real API, so these simulate it: page 1 returns a
`next_page_token` for the first query only, and page 2 repeats one ID to test
de-duplication.

## Refreshing

```
uv run python scripts/refresh_osv_fixtures.py
```

After running it, review the diff, update the **Fetched** date above, and re-run the tests.
