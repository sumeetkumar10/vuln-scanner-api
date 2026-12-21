import copy
import logging
from datetime import UTC, datetime

import pytest
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.types import JsonObject
from app.repositories import VulnCacheRepository
from app.repositories.vuln_cache_repository import _CHUNK
from tests.osv_fixtures import load_vuln

pytestmark = pytest.mark.integration


def _record(vuln_id: str, modified: str, **extra: object) -> JsonObject:
    return {"id": vuln_id, "modified": modified, "summary": f"{vuln_id} @ {modified}", **extra}


async def test_real_record_round_trip(session: AsyncSession) -> None:
    record = load_vuln("GHSA-29mw-wpgm-hmr9")
    repo = VulnCacheRepository(session)
    assert await repo.upsert_many([record]) == 1

    cached = await repo.get_many(["GHSA-29mw-wpgm-hmr9", "GHSA-not-cached"])
    assert set(cached) == {"GHSA-29mw-wpgm-hmr9"}
    row = cached["GHSA-29mw-wpgm-hmr9"]
    assert row.data == record
    assert row.modified == datetime.fromisoformat(record["modified"])
    assert row.withdrawn is None
    assert row.fetched_at is not None


async def test_withdrawn_is_copied(session: AsyncSession) -> None:
    record = load_vuln("GHSA-27h2-hvpr-p74q")
    repo = VulnCacheRepository(session)
    await repo.upsert_many([record])
    row = (await repo.get_many([record["id"]]))[record["id"]]
    assert row.withdrawn == datetime.fromisoformat(record["withdrawn"])


async def test_newer_record_replaces_older(session: AsyncSession) -> None:
    repo = VulnCacheRepository(session)
    await repo.upsert_many([_record("T-1", "2026-01-01T00:00:00Z")])
    await repo.upsert_many([_record("T-1", "2026-02-01T00:00:00Z")])
    row = (await repo.get_many(["T-1"]))["T-1"]
    assert row.modified == datetime(2026, 2, 1, tzinfo=UTC)
    assert row.data["summary"] == "T-1 @ 2026-02-01T00:00:00Z"


async def test_older_record_never_replaces_newer(session: AsyncSession) -> None:
    repo = VulnCacheRepository(session)
    await repo.upsert_many([_record("T-2", "2026-02-01T00:00:00Z")])
    await repo.upsert_many([_record("T-2", "2026-01-01T00:00:00Z")])
    row = (await repo.get_many(["T-2"]))["T-2"]
    assert row.modified == datetime(2026, 2, 1, tzinfo=UTC)
    assert row.data["summary"] == "T-2 @ 2026-02-01T00:00:00Z"


async def test_duplicate_ids_in_one_batch_keep_the_newest(session: AsyncSession) -> None:
    repo = VulnCacheRepository(session)
    count = await repo.upsert_many(
        [
            _record("T-3", "2026-01-01T00:00:00Z"),
            _record("T-3", "2026-03-01T00:00:00Z"),
            _record("T-3", "2026-02-01T00:00:00Z"),
        ]
    )
    assert count == 1
    row = (await repo.get_many(["T-3"]))["T-3"]
    assert row.modified == datetime(2026, 3, 1, tzinfo=UTC)


async def test_nanosecond_timestamps_are_accepted(session: AsyncSession) -> None:
    repo = VulnCacheRepository(session)
    assert await repo.upsert_many([_record("T-4", "2026-01-01T00:00:00.123456789Z")]) == 1


@pytest.mark.parametrize(
    ("record", "reason"),
    [
        ({"modified": "2026-01-01T00:00:00Z"}, "without an id"),
        ({"id": "T-5"}, "invalid 'modified'"),
        ({"id": "T-5", "modified": "yesterday"}, "invalid 'modified'"),
        ({"id": "T-5", "modified": "2026-01-01T00:00:00"}, "invalid 'modified'"),  # no tz
        (
            {"id": "T-5", "modified": "2026-01-01T00:00:00Z", "withdrawn": "soon"},
            "invalid 'withdrawn'",
        ),
    ],
)
async def test_unusable_records_are_not_cached(
    session: AsyncSession, caplog: pytest.LogCaptureFixture, record: JsonObject, reason: str
) -> None:
    repo = VulnCacheRepository(session)
    with caplog.at_level(logging.WARNING):
        assert await repo.upsert_many([record]) == 0
    assert reason in caplog.text
    assert await repo.get_many(["T-5"]) == {}


async def test_large_batches_cross_the_chunk_boundary(session: AsyncSession) -> None:
    # Deliberately more than two full chunks plus a partial one (2500 with _CHUNK = 1000),
    # so both the upsert and the lookup must split into three statements.
    total = 2 * _CHUNK + _CHUNK // 2
    records = [_record(f"BULK-{i:05d}", "2026-01-01T00:00:00Z") for i in range(total)]
    statements: list[str] = []

    def record_statement(*args: object) -> None:
        statement = args[2]  # (conn, cursor, statement, parameters, context, executemany)
        assert isinstance(statement, str)
        statements.append(statement.lstrip().split(None, 1)[0].upper())

    connection = (await session.connection()).sync_connection
    assert connection is not None
    event.listen(connection, "before_cursor_execute", record_statement)
    try:
        repo = VulnCacheRepository(session)
        assert await repo.upsert_many(records) == total
        cached = await repo.get_many([r["id"] for r in records] + ["BULK-missing"])
    finally:
        event.remove(connection, "before_cursor_execute", record_statement)

    assert len(cached) == total
    assert statements.count("INSERT") == 3
    assert statements.count("SELECT") == 3


async def test_stored_data_is_not_mutated_by_later_changes(session: AsyncSession) -> None:
    record = _record("T-6", "2026-01-01T00:00:00Z")
    original = copy.deepcopy(record)
    repo = VulnCacheRepository(session)
    await repo.upsert_many([record])
    record["summary"] = "changed in memory"
    session.expunge_all()
    assert (await repo.get_many(["T-6"]))["T-6"].data == original
