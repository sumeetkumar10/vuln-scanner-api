# vuln-scanner-api

REST API that scans dependency manifests (requirements.txt, package.json,
package-lock.json v2/v3) for known vulnerabilities using OSV.dev, scores
them from CVSS vectors, stores scans in PostgreSQL and returns a report.
Personal portfolio project, public repo.

Full design and build order: [docs/PLAN.md](docs/PLAN.md). Read it before starting a step,
and update it in the same PR when the design changes.

## Stack

Python 3.12, FastAPI, SQLAlchemy 2.0 (async) + PostgreSQL 16, Alembic,
httpx, Pydantic v2, uv, ruff, mypy (strict), pytest + respx, Docker Compose,
GitHub Actions.

## Commands

- Install: `uv sync`
- Lint/format: `uv run ruff check .` and `uv run ruff format --check .`
- Types: `uv run mypy app tests scripts`
- Tests: `uv run pytest`. Integration tests (`tests/integration/`, marker
  `integration`) need Postgres: `docker compose up -d db`. They use
  `TEST_DATABASE_URL` (default `vuln_scanner_test`, created automatically) and are
  skipped if Postgres is down, except in CI (`CI` set), where they fail.
  Unit tests only: `uv run pytest -m "not integration"`
- Run app: `docker compose up` (applies migrations on start; API on http://localhost:8000)
- Migrations (need `docker compose up -d db` first): `uv run alembic upgrade head` /
  `uv run alembic revision --autogenerate -m "..."`

## Architecture rules

- Layers: api (routers) → services → repositories / clients. Routers stay thin;
  no business logic or DB access in routers.
- Parsers and clients raise domain exceptions; only `app/core/errors.py`
  maps them to HTTP status codes (problem+json).
- Everything async. Fully typed; no `Any` or `type: ignore` without a comment
  explaining why.
- Config only through `app/core/config.py` (pydantic-settings); never
  hard-code URLs, timeouts or secrets.

## Correctness rules (this is a security tool)

- Never under-report. A finding whose details can't be fetched is kept with
  severity UNKNOWN, never dropped.
- Never guess versions. Ranged or unpinned dependencies are reported as
  unverifiable and never sent to OSV.
- Dedupe findings by alias group so counts aren't inflated.
- Skip withdrawn advisories.
- Past reports must stay reproducible: copy severity and fixes onto findings.

## Testing rules

- Tests never touch the real network (respx with assert_all_mocked).
- OSV fixtures in tests/fixtures/osv/ are frozen snapshots; never refetch
  them in tests or CI. Synthetic fixtures must be documented in its README.
- Every bug fix comes with a test that would have caught it.
- Don't change a test's expectation just to make it pass. If you think the
  test is wrong, explain why and wait for my OK.

## Workflow rules

- One feature branch per build step, created from an up-to-date main.
  Never commit to main.
- Before reporting a step as done: run ruff check, ruff format --check, mypy
  and pytest; fix failures; report real counts (passed/failed/skipped).
- Stop after each step with a summary: what changed, which files, test
  results, and decisions I should review.
- Never commit, push or open a PR until I ask. When I do: clear commit
  message, push the branch, open a PR with a description. I merge it myself.

## Guardrails

- Ask before downloading anything over ~10 MB, adding a new dependency, or
  calling external services beyond the approved plan.
- Versions pinned by hand (images, tools, actions) must be at least 7 days old, matching
  the Dependabot cooldown, unless I approve an exception.
- Never commit .env, secrets, tokens or real customer data.
- This is clean-room work: no code, designs or data from my employer.
- Ask before deleting files outside what the current step changes.
- Never run destructive git commands (reset --hard, checkout/restore that discards changes,
  branch -D, clean -f, force-push) without asking first; force-push only to our own feature
  branches after a rebase.
