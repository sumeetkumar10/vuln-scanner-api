import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.engine import URL
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine

from tests.integration.conftest import (
    alembic,
    create_database,
    database_url_for_tests,
    drop_database,
)

pytestmark = pytest.mark.integration

TABLES = {"scans", "scan_dependencies", "findings", "osv_vulnerabilities"}
ENUMS = {"scan_status", "pin_status", "severity", "severity_source"}


async def _names(url: URL, query: str) -> set[str]:
    engine = create_async_engine(url)
    try:
        async with engine.connect() as conn:
            return set((await conn.scalars(text(query))).all())
    finally:
        await engine.dispose()


async def _tables(url: URL) -> set[str]:
    return await _names(url, "SELECT tablename FROM pg_tables WHERE schemaname = 'public'")


async def _enums(url: URL) -> set[str]:
    return await _names(
        url,
        "SELECT t.typname FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace "
        "WHERE t.typtype = 'e' AND n.nspname = 'public'",
    )


async def test_upgrade_downgrade_upgrade_in_throwaway_database(pg_admin: AsyncEngine) -> None:
    # Own database, created and dropped here: independent of the shared test DB and of
    # test order.
    name = f"vuln_scanner_migrations_{uuid.uuid4().hex[:12]}"
    url = database_url_for_tests().set(database=name)
    await create_database(pg_admin, name)
    try:
        await alembic("upgrade", url, "head")
        assert await _tables(url) == TABLES | {"alembic_version"}
        assert await _enums(url) == ENUMS

        await alembic("check", url)  # models and migrations agree (no autogenerate diff)

        await alembic("downgrade", url, "base")
        assert await _tables(url) == {"alembic_version"}
        assert await _enums(url) == set()  # enum types dropped too

        await alembic("upgrade", url, "head")  # would fail on leftover enum types
        assert await _tables(url) == TABLES | {"alembic_version"}
    finally:
        await drop_database(pg_admin, name)
    assert name not in await _names(
        database_url_for_tests().set(database="postgres"), "SELECT datname FROM pg_database"
    )


@pytest.mark.parametrize(
    ("table", "expected"),
    [
        # Lookups by the leading FK column use the unique keys: no separate FK indexes.
        (
            "scan_dependencies",
            {"pk_scan_dependencies", "uq_scan_dependencies_scan_id_normalized_name_version"},
        ),
        (
            "findings",
            {"pk_findings", "uq_findings_scan_dependency_id_vuln_id", "ix_findings_vuln_id"},
        ),
        ("scans", {"pk_scans"}),
        ("osv_vulnerabilities", {"pk_osv_vulnerabilities"}),
    ],
)
async def test_indexes(session: AsyncSession, table: str, expected: set[str]) -> None:
    rows = await session.scalars(
        text("SELECT indexname FROM pg_indexes WHERE tablename = :t"), {"t": table}
    )
    assert set(rows.all()) == expected


async def test_vuln_id_index_covers_vuln_id(session: AsyncSession) -> None:
    definition = await session.scalar(
        text("SELECT indexdef FROM pg_indexes WHERE indexname = 'ix_findings_vuln_id'")
    )
    assert definition is not None
    assert definition.endswith("(vuln_id)")


async def test_dependency_key_is_nulls_not_distinct(session: AsyncSession) -> None:
    definition = await session.scalar(
        text(
            "SELECT indexdef FROM pg_indexes "
            "WHERE indexname = 'uq_scan_dependencies_scan_id_normalized_name_version'"
        )
    )
    assert definition is not None
    assert "NULLS NOT DISTINCT" in definition
