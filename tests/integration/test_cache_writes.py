"""Cache writes under concurrency and failure, and what a failed query logs (F10).

These tests commit on several connections through the app's own engine, so they use a throwaway
database instead of the rolled-back session of the other tests.
"""

import asyncio
import logging
import traceback
import uuid
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from datetime import UTC, datetime

import httpx
import pytest
from sqlalchemy import event, func, select, text
from sqlalchemy.exc import DBAPIError, OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.clients.osv import OsvClient
from app.core.config import Settings
from app.core.errors import UpstreamUnavailableError
from app.core.types import JsonObject, ScanStatus
from app.db.models import OsvVulnerability, Scan
from app.db.session import create_engine, create_sessionmaker
from app.main import create_app
from app.repositories import VulnCacheRepository
from app.repositories.vuln_cache_repository import _CHUNK
from app.services.osv_service import OsvService
from app.services.scan_service import ScanService
from tests.conftest import OSV_TEST_BASE_URL
from tests.integration.conftest import (
    alembic,
    create_database,
    database_url_for_tests,
    drop_database,
)
from tests.integration.osv_mock import OsvMock

pytestmark = pytest.mark.integration

type Sessions = async_sessionmaker[AsyncSession]

SCANS = "/api/v1/scans"
MODIFIED = "2026-01-01T00:00:00Z"
DEADLOCK = "40P01"
# Must never be logged: in the manifest and in the advisories.
UPLOADED = "s3cret"
ADVISORY = "advisory-body-text"
MANIFEST = (
    b"-r https://user:s3cret@host/base.txt\npkg==1.0\nown @ https://user:s3cret@host/own.whl\n"
)


@pytest.fixture(scope="module")
async def database_url(pg_admin: AsyncEngine) -> AsyncIterator[str]:
    name = f"vuln_scanner_cache_{uuid.uuid4().hex[:12]}"
    url = database_url_for_tests().set(database=name)
    await create_database(pg_admin, name)
    try:
        # Only how soon PostgreSQL reports a deadlock, not whether there is one.
        async with pg_admin.connect() as conn:
            await conn.execute(text(f"ALTER DATABASE \"{name}\" SET deadlock_timeout = '50ms'"))
        await alembic("upgrade", url)
        yield url.render_as_string(hide_password=False)
    finally:
        await drop_database(pg_admin, name)


@pytest.fixture
async def committed(database_url: str) -> AsyncIterator[Sessions]:
    """The app's own engine, with real commits; the tables are emptied afterwards."""
    engine = create_engine(database_url)
    try:
        yield create_sessionmaker(engine)
    finally:
        async with engine.begin() as conn:
            await conn.execute(text("TRUNCATE scans, osv_vulnerabilities CASCADE"))
        await engine.dispose()


@pytest.fixture
async def real_api(
    committed: Sessions, database_url: str, settings: Settings
) -> AsyncIterator[httpx.AsyncClient]:
    """The app exactly as it runs: nothing overridden, only the URLs changed."""
    app = create_app(settings.model_copy(update={"database_url": database_url}))
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            yield client


@asynccontextmanager
async def _refusing(sessions: Sessions, table: str, check: str) -> AsyncIterator[None]:
    """Make PostgreSQL refuse rows of ``table``. Its error message quotes the whole row."""
    async with sessions.begin() as session:
        await session.execute(
            text(f"ALTER TABLE {table} ADD CONSTRAINT refused CHECK ({check}) NOT VALID")
        )
    try:
        yield
    finally:
        async with sessions.begin() as session:
            await session.execute(text(f"ALTER TABLE {table} DROP CONSTRAINT refused"))


async def _until_blocked(sessions: Sessions, count: int) -> None:
    """Return once ``count`` connections wait for a lock that another one holds."""
    query = text(
        "SELECT count(*) FROM pg_stat_activity "
        "WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0"
    )
    async with asyncio.timeout(30), sessions() as session:
        while await session.scalar(query) != count:
            await session.rollback()  # pg_stat_activity is a snapshot per transaction


def _record(vuln_id: str) -> JsonObject:
    return {
        "id": vuln_id,
        "modified": MODIFIED,
        "summary": f"{ADVISORY} {vuln_id}",
        "affected": [{"package": {"ecosystem": "PyPI", "name": "pkg"}}],
    }


async def _cached_ids(sessions: Sessions) -> list[str]:
    async with sessions() as session:
        return sorted(await session.scalars(select(OsvVulnerability.id)))


async def _post(api: httpx.AsyncClient) -> httpx.Response:
    return await api.post(SCANS, files={"file": ("requirements.txt", MANIFEST)})


# ------------------------------------------------------------------ deadlock


async def _upsert(sessions: Sessions, records: list[JsonObject]) -> str | None:
    """Upsert in one transaction, like a scan does; return the SQLSTATE if it fails."""
    try:
        async with sessions.begin() as session:
            await VulnCacheRepository(session).upsert_many(records)
    except DBAPIError as exc:
        return str(getattr(exc.orig, "sqlstate", None))
    return None


@pytest.mark.parametrize("cached", [False, True], ids=["new", "cached"])
@pytest.mark.parametrize("rows", [10, 2 * _CHUNK + 500], ids=["one-chunk", "three-chunks"])
async def test_concurrent_upserts_in_opposite_order_do_not_deadlock(
    committed: Sessions, rows: int, cached: bool
) -> None:
    """Two scans cache the same advisories, one in the opposite order.

    A third transaction holds the middle row until both wait for a lock. If each scan locks rows in
    its own order, each then holds one half and needs the other's: a deadlock every time.
    """
    results: list[str | None] = []
    for attempt in range(3):
        records = [_record(f"R{attempt}-{i:05}") for i in range(rows)]
        if cached:
            assert await _upsert(committed, records) is None
        async with committed() as holder:
            await VulnCacheRepository(holder).upsert_many([records[rows // 2]])
            scans = [
                asyncio.create_task(_upsert(committed, order)) for order in (records, records[::-1])
            ]
            await _until_blocked(committed, 2)
            await holder.commit()
        results += await asyncio.gather(*scans)
    assert results.count(DEADLOCK) == 0, f"{results.count(DEADLOCK)} deadlocks in 3 rounds"
    assert results == [None] * 6
    assert len(await _cached_ids(committed)) == 3 * rows


async def test_concurrent_repairs_of_future_dates_do_not_deadlock(committed: Sessions) -> None:
    """Like above, but every cached row has a date in the future, so an older record replaces it."""
    records = [_record(f"R-{i}") for i in range(10)]
    future = datetime(2099, 1, 1, tzinfo=UTC)
    async with committed.begin() as session:
        session.add_all(OsvVulnerability(id=r["id"], modified=future, data=r) for r in records)
    async with committed() as holder:
        await VulnCacheRepository(holder).upsert_many([records[5]])
        scans = [
            asyncio.create_task(_upsert(committed, order)) for order in (records, records[::-1])
        ]
        await _until_blocked(committed, 2)
        await holder.commit()
    assert await asyncio.gather(*scans) == [None, None]
    async with committed() as session:
        dates = (await session.scalars(select(OsvVulnerability.modified))).all()
    assert dates == [datetime.fromisoformat(MODIFIED)] * 10


# ------------------------------------------------------------------ failed cache write


async def test_failed_cache_write_does_not_fail_the_scan(
    real_api: httpx.AsyncClient,
    committed: Sessions,
    osv_mock: OsvMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    ids = [f"GHSA-{i}" for i in range(3)]
    osv_mock.add("PyPI", "pkg", "1.0", *map(_record, ids))

    async with _refusing(committed, "osv_vulnerabilities", "false"):
        with caplog.at_level(logging.INFO):
            first = await _post(real_api)
    assert first.status_code == 201, first.text
    assert [f["id"] for f in first.json()["packages"][0]["findings"]] == ids
    assert await _cached_ids(committed) == []
    [warning] = [r for r in caplog.records if r.levelno >= logging.WARNING and "cache" in r.msg]
    assert warning.levelno == logging.WARNING
    assert "3 " in warning.getMessage()
    assert "IntegrityError" in warning.getMessage()
    assert ADVISORY not in caplog.text
    assert UPLOADED not in caplog.text

    second = await _post(real_api)  # nothing was cached: fetched again, and cached now
    assert osv_mock.fetched == [*ids, *ids]
    assert await _cached_ids(committed) == ids
    third = await _post(real_api)
    assert len(osv_mock.fetched) == 6
    for later in (second, third):
        assert later.json()["packages"] == first.json()["packages"]


@pytest.mark.parametrize("bad", [[0], [6], [1, 2, 5]], ids=["first", "last", "several"])
async def test_only_the_refused_records_are_not_cached(
    real_api: httpx.AsyncClient,
    committed: Sessions,
    osv_mock: OsvMock,
    caplog: pytest.LogCaptureFixture,
    bad: list[int],
) -> None:
    ids = [f"GHSA-{i}" for i in range(7)]
    refused = [ids[i] for i in bad]
    osv_mock.add("PyPI", "pkg", "1.0", *map(_record, ids))
    listed = ", ".join(f"'{i}'" for i in refused)
    async with _refusing(committed, "osv_vulnerabilities", f"id NOT IN ({listed})"):
        with caplog.at_level(logging.INFO):
            first = await _post(real_api)
        assert first.status_code == 201, first.text
        assert [f["id"] for f in first.json()["packages"][0]["findings"]] == ids
        assert await _cached_ids(committed) == [i for i in ids if i not in refused]
        [warning] = [r for r in caplog.records if r.levelno >= logging.WARNING and "cache" in r.msg]
        assert f"{len(bad)} of 7 records" in warning.getMessage()
        assert "SQLSTATE 23514" in warning.getMessage()
        assert ADVISORY not in caplog.text

        osv_mock.fetched.clear()
        second = await _post(real_api)
        assert sorted(osv_mock.fetched) == refused
        assert second.json()["packages"] == first.json()["packages"]


async def test_records_refused_by_the_driver_or_postgresql_are_skipped(
    committed: Sessions,
) -> None:
    """The client filters these out already; the cache must not depend on that."""
    good = [_record("GHSA-1"), _record("GHSA-5")]
    bad = [
        {**_record("GHSA-2"), "details": "a\x00b"},
        {**_record("GHSA-3"), "details": "\ud800"},
        {**_record("GHSA-4"), "score": float("nan")},
        {**_record("GHSA-6"), "modified": "0001-01-01T00:00:00+14:00"},
    ]
    assert await _upsert(committed, [*bad, *good]) is None
    assert await _cached_ids(committed) == ["GHSA-1", "GHSA-5"]


async def test_cache_write_gives_up_when_everything_is_refused(
    committed: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Otherwise a broken table would cost two statements per record, up to 30,000 records."""
    monkeypatch.setattr("app.repositories.vuln_cache_repository._MAX_REFUSED", 3)
    records = [_record(f"GHSA-{i:02}") for i in range(40)]
    statements: list[str] = []

    def count(*args: object) -> None:
        statements.append(str(args[2]))

    async with (
        _refusing(committed, "osv_vulnerabilities", "false"),
        committed.begin() as session,
    ):
        connection = (await session.connection()).sync_connection
        assert connection is not None
        event.listen(connection, "before_cursor_execute", count)
        assert await VulnCacheRepository(session).upsert_many(records) == 0
    assert sum(s.startswith("INSERT") for s in statements) < 15


async def test_other_database_errors_are_not_retried_per_record(committed: Sessions) -> None:
    """Such as a full disk or a lost connection: every record would fail in the same way."""
    async with committed.begin() as session:
        await session.execute(text("ALTER TABLE osv_vulnerabilities RENAME TO renamed"))
    try:
        assert await _upsert(committed, [_record("GHSA-1"), _record("GHSA-2")]) == "42P01"
    finally:
        async with committed.begin() as session:
            await session.execute(text("ALTER TABLE renamed RENAME TO osv_vulnerabilities"))


async def test_programming_error_in_the_cache_write_still_fails_the_scan(
    real_api: httpx.AsyncClient, osv_mock: OsvMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def bug(*_: object) -> int:
        raise RuntimeError("bug")

    osv_mock.add("PyPI", "pkg", "1.0", _record("GHSA-1"))
    monkeypatch.setattr(VulnCacheRepository, "upsert_many", bug)
    assert (await _post(real_api)).status_code == 500


async def test_cancellation_during_the_cache_write_marks_the_scan_failed(
    committed: Sessions, settings: Settings, osv_mock: OsvMock
) -> None:
    osv_mock.add("PyPI", "pkg", "1.0", _record("GHSA-1"))
    async with httpx.AsyncClient(base_url=OSV_TEST_BASE_URL) as http:
        osv = OsvService(OsvClient(http, settings), committed)
        service = ScanService(committed, osv, settings)
        async with committed() as holder:
            await VulnCacheRepository(holder).upsert_many([_record("GHSA-1")])
            scan = asyncio.create_task(service.create_scan(MANIFEST, filename="requirements.txt"))
            await _until_blocked(committed, 1)  # the scan's cache write waits for the holder
            scan.cancel()
            with pytest.raises(asyncio.CancelledError):
                await scan
    async with committed() as session:
        saved = (await session.execute(select(Scan))).scalar_one()
        assert (saved.status, saved.error) == (ScanStatus.FAILED, "cancelled")
        assert await session.scalar(select(func.count()).select_from(OsvVulnerability)) == 0


# ------------------------------------------------------------------ chunks (F15b)


@pytest.fixture
def small_chunks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.services.osv_service._CHUNK", 2)


@pytest.mark.usefixtures("small_chunks")
async def test_scan_that_hits_the_deadline_keeps_its_finished_chunks(
    committed: Sessions, settings: Settings, osv_mock: OsvMock
) -> None:
    """So a retry gets further."""
    ids = [f"GHSA-{i}" for i in range(7)]
    osv_mock.add("PyPI", "pkg", "1.0", *map(_record, ids))

    async def hang_in_the_third_chunk(request: httpx.Request) -> None:
        if request.url.path.endswith(tuple(ids[4:])):
            await asyncio.sleep(3600)

    osv_mock.before_detail = hang_in_the_third_chunk
    limited = settings.model_copy(update={"osv_total_timeout": 3})
    async with httpx.AsyncClient(base_url=OSV_TEST_BASE_URL) as http:
        service = ScanService(committed, OsvService(OsvClient(http, limited), committed), limited)
        with pytest.raises(UpstreamUnavailableError, match="overall deadline"):
            await service.create_scan(MANIFEST, filename="requirements.txt")
        first = await _cached_ids(committed)
        assert first == ids[:4]

        osv_mock.fetched.clear()
        osv_mock.before_detail = None
        report = await service.create_scan(MANIFEST, filename="requirements.txt")
    assert sorted(osv_mock.fetched) == ids[4:]
    assert [f.id for f in report.packages[0].findings] == ids
    assert await _cached_ids(committed) == ids


@pytest.mark.usefixtures("small_chunks")
async def test_no_transaction_is_open_while_waiting_on_osv(
    real_api: httpx.AsyncClient, committed: Sessions, osv_mock: OsvMock
) -> None:
    ids = [f"GHSA-{i}" for i in range(5)]
    osv_mock.add("PyPI", "pkg", "1.0", *map(_record, ids))
    open_transactions: list[int] = []

    one_at_a_time = asyncio.Lock()  # or the checks would see each other's transactions

    async def check(_: httpx.Request) -> None:
        async with one_at_a_time, committed() as session:
            open_transactions.append(
                await session.scalar(
                    text(
                        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                        "AND state LIKE 'idle in transaction%' AND pid <> pg_backend_pid()"
                    )
                )
                or 0
            )

    osv_mock.before_detail = check
    assert (await _post(real_api)).status_code == 201
    assert open_transactions == [0] * 5


@pytest.mark.usefixtures("small_chunks")
async def test_refused_records_are_skipped_in_every_chunk(
    real_api: httpx.AsyncClient, committed: Sessions, osv_mock: OsvMock
) -> None:
    ids = [f"GHSA-{i}" for i in range(6)]
    osv_mock.add("PyPI", "pkg", "1.0", *map(_record, ids))
    async with _refusing(committed, "osv_vulnerabilities", "id NOT IN ('GHSA-0', 'GHSA-3')"):
        resp = await _post(real_api)
    assert [f["id"] for f in resp.json()["packages"][0]["findings"]] == ids
    assert await _cached_ids(committed) == ["GHSA-1", "GHSA-2", "GHSA-4", "GHSA-5"]


@pytest.mark.usefixtures("small_chunks")
@pytest.mark.parametrize("reason", ["database error", "too many refused"])
async def test_caching_stops_for_the_scan_once_it_is_pointless(
    real_api: httpx.AsyncClient,
    committed: Sessions,
    osv_mock: OsvMock,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    reason: str,
) -> None:
    """Otherwise a broken cache would be tried, and logged, again for every chunk."""
    ids = [f"GHSA-{i}" for i in range(9)]
    osv_mock.add("PyPI", "pkg", "1.0", *map(_record, ids))
    monkeypatch.setattr("app.repositories.vuln_cache_repository._MAX_REFUSED", 3)
    calls = 0
    original = VulnCacheRepository.upsert_many

    async def counted(self: VulnCacheRepository, records: Iterable[JsonObject]) -> int:
        nonlocal calls
        calls += 1
        if reason == "database error":
            raise OperationalError("INSERT", {}, Exception("disk full"))
        return await original(self, records)

    monkeypatch.setattr(VulnCacheRepository, "upsert_many", counted)
    async with _refusing(committed, "osv_vulnerabilities", "false"):
        with caplog.at_level(logging.WARNING):
            resp = await _post(real_api)
    assert [f["id"] for f in resp.json()["packages"][0]["findings"]] == ids
    assert calls == (1 if reason == "database error" else 2)
    assert len([r for r in caplog.records if "cache" in r.msg]) == calls


# ------------------------------------------------------------------ logs


async def test_failed_query_before_the_scan_is_saved_logs_no_values(
    real_api: httpx.AsyncClient, committed: Sessions, caplog: pytest.LogCaptureFixture
) -> None:
    async with _refusing(committed, "scan_dependencies", "false"):
        with caplog.at_level(logging.INFO), pytest.raises(DBAPIError) as raised:
            await _post(real_api)
    assert "unhandled error" in caplog.text
    # The server logs the re-raised error again, with every exception it was raised from.
    logged = caplog.text + "".join(traceback.format_exception(raised.value))
    assert "CheckViolationError" in logged
    assert "23514" in logged
    assert UPLOADED not in logged


@pytest.mark.parametrize(
    ("table", "check"),
    [("findings", "false"), ("scans", "status <> 'completed'")],
    ids=["findings", "scan"],
)
async def test_failed_scan_logs_the_error_type_but_no_values(
    real_api: httpx.AsyncClient,
    committed: Sessions,
    osv_mock: OsvMock,
    caplog: pytest.LogCaptureFixture,
    table: str,
    check: str,
) -> None:
    osv_mock.add("PyPI", "pkg", "1.0", _record("GHSA-1"))
    async with _refusing(committed, table, check):
        with caplog.at_level(logging.INFO):
            resp = await _post(real_api)
    assert resp.status_code == 500
    assert f"scan {resp.json()['scan_id']} failed" in caplog.text
    assert "IntegrityError" in caplog.text
    assert "scan_service.py" in caplog.text  # still says where
    assert UPLOADED not in caplog.text
    assert ADVISORY not in caplog.text


async def test_failed_scan_does_not_log_messages_of_other_errors(
    real_api: httpx.AsyncClient,
    osv_mock: OsvMock,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*_: object) -> None:
        raise ValueError(f"bad value {UPLOADED}")

    osv_mock.add("PyPI", "pkg", "1.0", _record("GHSA-1"))
    monkeypatch.setattr("app.services.scan_service.dedupe_by_alias", boom)
    with caplog.at_level(logging.INFO):
        assert (await _post(real_api)).status_code == 500
    assert "ValueError" in caplog.text
    assert "in boom" in caplog.text
    assert UPLOADED not in caplog.text


async def test_values_refused_by_the_driver_are_not_in_the_error(committed: Sessions) -> None:
    """asyncpg checks arguments itself and quotes them, before PostgreSQL sees them."""
    async with committed() as session:
        with pytest.raises(DBAPIError) as raised:
            await session.execute(select(Scan).where(Scan.filename == f"{UPLOADED}\ud800"))
    shown = "".join(traceback.format_exception(raised.value))
    assert "DataError" in shown
    assert UPLOADED not in shown
