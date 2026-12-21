"""PostgreSQL fixtures for integration tests.

- ``TEST_DATABASE_URL`` (default: ``vuln_scanner_test`` on the Compose database); the
  database is created if missing and migrated to head once per session.
- Each test gets a session inside a transaction that is rolled back afterwards.
- Postgres unreachable: the tests are skipped locally, but fail when ``CI`` is set.
"""

import asyncio
import os
import re
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine

from alembic import command

DEFAULT_TEST_DATABASE_URL = "postgresql+asyncpg://vuln:vuln@localhost:5432/vuln_scanner_test"
ROOT = Path(__file__).resolve().parents[2]
_DB_NAME_RE = re.compile(r"^[a-z0-9_]+$")


def database_url_for_tests() -> URL:
    return make_url(os.environ.get("TEST_DATABASE_URL", DEFAULT_TEST_DATABASE_URL))


def alembic_config(url: URL) -> Config:
    """The CLI's alembic.ini, pointed at ``url``."""
    cfg = Config(str(ROOT / "alembic.ini"))
    url_text = url.render_as_string(hide_password=False).replace("%", "%%")
    cfg.set_main_option("sqlalchemy.url", url_text)
    return cfg


async def alembic(action: str, url: URL, revision: str | None = None) -> None:
    """Run an Alembic command in a worker thread (env.py calls asyncio.run itself)."""
    cfg = alembic_config(url)
    if action == "check":
        await asyncio.to_thread(command.check, cfg)
    elif action == "upgrade":
        await asyncio.to_thread(command.upgrade, cfg, revision or "head")
    elif action == "downgrade":
        await asyncio.to_thread(command.downgrade, cfg, revision or "base")
    else:
        raise ValueError(action)


async def create_database(admin: AsyncEngine, name: str) -> None:
    if not _DB_NAME_RE.match(name):
        raise ValueError(f"unexpected database name {name!r}")
    async with admin.connect() as conn:
        exists = await conn.scalar(
            text("SELECT 1 FROM pg_database WHERE datname = :name"), {"name": name}
        )
        if not exists:
            await conn.execute(text(f'CREATE DATABASE "{name}"'))


async def drop_database(admin: AsyncEngine, name: str) -> None:
    if not _DB_NAME_RE.match(name):
        raise ValueError(f"unexpected database name {name!r}")
    async with admin.connect() as conn:
        await conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))


@pytest.fixture(scope="session")
async def pg_admin() -> AsyncIterator[AsyncEngine]:
    """Autocommit engine on the ``postgres`` maintenance DB (to create/drop databases)."""
    url = database_url_for_tests()
    engine = create_async_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    try:
        async with asyncio.timeout(5), engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except (OSError, TimeoutError, SQLAlchemyError) as exc:
        await engine.dispose()
        message = (
            f"PostgreSQL not reachable at {url.render_as_string()} ({type(exc).__name__}); "
            "start it with: docker compose up -d db"
        )
        if os.environ.get("CI"):
            pytest.fail(message)
        pytest.skip(message)
    yield engine
    await engine.dispose()


@pytest.fixture(scope="session")
async def migrated_engine(pg_admin: AsyncEngine) -> AsyncIterator[AsyncEngine]:
    url = database_url_for_tests()
    assert url.database
    await create_database(pg_admin, url.database)
    await alembic("upgrade", url, "head")
    engine = create_async_engine(url)
    yield engine
    await engine.dispose()


@pytest.fixture
async def session(migrated_engine: AsyncEngine) -> AsyncIterator[AsyncSession]:
    async with migrated_engine.connect() as conn:
        transaction = await conn.begin()
        db_session = AsyncSession(
            bind=conn, join_transaction_mode="create_savepoint", expire_on_commit=False
        )
        try:
            yield db_session
        finally:
            await db_session.close()
            if transaction.is_active:
                await transaction.rollback()
