"""PostgreSQL fixtures for integration tests.

- ``TEST_DATABASE_URL`` (default: ``vuln_scanner_test`` on the Compose database); the
  database is created if missing and migrated to head once per session.
- Each test gets a session (or a sessionmaker, for code that opens its own
  transactions) inside a transaction that is rolled back afterwards.
- Postgres unreachable: the tests are skipped locally, but fail when ``CI`` is set.
"""

import asyncio
import os
import re
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
import respx
from alembic.config import Config
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from alembic import command
from app.api.deps import get_sessionmaker
from app.core.config import Settings
from app.main import create_app
from tests.integration.osv_mock import OsvMock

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


@pytest.fixture
async def sessions(migrated_engine: AsyncEngine) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Sessionmaker for code that runs its own transactions (the services).

    Every session joins one outer transaction on one connection; their
    ``begin()``/commit become savepoints, and everything is rolled back at the end.
    """
    async with migrated_engine.connect() as conn:
        transaction = await conn.begin()
        try:
            yield async_sessionmaker(
                bind=conn, expire_on_commit=False, join_transaction_mode="create_savepoint"
            )
        finally:
            if transaction.is_active:
                await transaction.rollback()


@pytest.fixture
def osv_mock(respx_mock: respx.MockRouter) -> OsvMock:
    return OsvMock(respx_mock)


@pytest.fixture
def api_app(settings: Settings, sessions: async_sessionmaker[AsyncSession]) -> FastAPI:
    """The real app, its sessionmaker replaced by the rolled-back test one."""
    test_settings = settings.model_copy(
        update={"database_url": database_url_for_tests().render_as_string(hide_password=False)}
    )
    app = create_app(test_settings)
    app.dependency_overrides[get_sessionmaker] = lambda: sessions
    return app


@pytest.fixture
async def api(api_app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    """HTTP client for ``api_app`` with its lifespan running (shared OSV httpx client)."""
    async with api_app.router.lifespan_context(api_app):
        transport = httpx.ASGITransport(app=api_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            yield client
