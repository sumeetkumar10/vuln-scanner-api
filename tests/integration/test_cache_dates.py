"""Advisories whose ``modified`` date is in the future: used, but never cached or trusted.

Such a record would look newer than every correction, so it would stay in the cache.
"""

from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.clients.osv import OsvClient
from app.core.config import Settings
from app.core.types import JsonObject
from app.db.models import OsvVulnerability
from app.parsers.registry import default_registry
from app.repositories import VulnCacheRepository
from app.services.osv_service import OsvService
from tests.conftest import OSV_TEST_BASE_URL
from tests.integration.osv_mock import OsvMock

pytestmark = pytest.mark.integration

type Sessions = async_sessionmaker[AsyncSession]

PAST = "2026-01-01T00:00:00Z"
FUTURE = "2099-01-01T00:00:00Z"
NOW = datetime(2026, 6, 1, 12, tzinfo=UTC)
MANIFEST = b"pkg==1.0\n"


def _record(label: str, modified: str, vuln_id: str = "ADV") -> JsonObject:
    return {
        "id": vuln_id,
        "modified": modified,
        "summary": f"{label} {modified}",
        "database_specific": {"severity": label},
        "affected": [{"package": {"ecosystem": "PyPI", "name": "pkg"}}],
    }


async def _severity(api: httpx.AsyncClient) -> str:
    resp = await api.post("/api/v1/scans", files={"file": ("requirements.txt", MANIFEST)})
    assert resp.status_code == 201, resp.text[:500]
    [finding] = resp.json()["packages"][0]["findings"]
    return str(finding["severity"])


async def _cached(sessions: Sessions, vuln_id: str = "ADV") -> JsonObject | None:
    async with sessions() as session:
        row = await session.get(OsvVulnerability, vuln_id)
        return None if row is None else row.data


async def test_correction_of_a_record_from_the_future_is_reported(
    api: httpx.AsyncClient, osv_mock: OsvMock, sessions: Sessions
) -> None:
    osv_mock.add("PyPI", "pkg", "1.0", _record("LOW", FUTURE))
    assert await _severity(api) == "low"  # used, so the finding isn't lost
    assert await _cached(sessions) is None

    corrected = _record("CRITICAL", PAST)
    osv_mock.add("PyPI", "pkg", "1.0", corrected)
    assert await _severity(api) == "critical"
    assert await _cached(sessions) == corrected

    osv_mock.fetched.clear()
    assert await _severity(api) == "critical"
    assert osv_mock.fetched == []


async def test_cached_record_from_the_future_is_fetched_again_and_replaced(
    api: httpx.AsyncClient, osv_mock: OsvMock, sessions: Sessions
) -> None:
    """A row that an earlier version of the app saved."""
    async with sessions.begin() as session:
        session.add(
            OsvVulnerability(
                id="ADV", modified=datetime.fromisoformat(FUTURE), data=_record("LOW", FUTURE)
            )
        )
    corrected = _record("CRITICAL", PAST)
    osv_mock.add("PyPI", "pkg", "1.0", corrected)
    assert await _severity(api) == "critical"
    assert osv_mock.fetched == ["ADV"]
    assert await _cached(sessions) == corrected

    assert await _severity(api) == "critical"
    assert osv_mock.fetched == ["ADV"]  # repaired: not fetched a second time


@pytest.mark.parametrize(
    ("after", "is_cached"),
    [(timedelta(0), True), (timedelta(microseconds=1), False)],
    ids=["exactly-now", "a-microsecond-later"],
)
async def test_the_limit_is_exactly_now(
    settings: Settings, osv_mock: OsvMock, sessions: Sessions, after: timedelta, is_cached: bool
) -> None:
    record = _record("HIGH", (NOW + after).isoformat())
    osv_mock.add("PyPI", "pkg", "1.0", record)
    dependencies = default_registry.parse(MANIFEST, filename="requirements.txt").dependencies
    async with httpx.AsyncClient(base_url=OSV_TEST_BASE_URL) as http:
        service = OsvService(OsvClient(http, settings), sessions, clock=lambda: NOW)
        for _ in range(2):
            assert "ADV" in (await service.find_vulns(dependencies)).records
    assert await _cached(sessions) == (record if is_cached else None)
    assert osv_mock.fetched == ["ADV"] * (1 if is_cached else 2)


async def test_the_clock_is_read_once_per_scan(
    settings: Settings, osv_mock: OsvMock, sessions: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Also with several chunks, so that all of them agree on what is in the future."""
    monkeypatch.setattr("app.services.osv_service._CHUNK", 1)
    osv_mock.add("PyPI", "pkg", "1.0", *(_record("HIGH", PAST, f"ADV-{i}") for i in range(3)))
    dependencies = default_registry.parse(MANIFEST, filename="requirements.txt").dependencies
    readings: list[datetime] = []

    def clock() -> datetime:
        readings.append(NOW)
        return NOW

    async with httpx.AsyncClient(base_url=OSV_TEST_BASE_URL) as http:
        await OsvService(OsvClient(http, settings), sessions, clock=clock).find_vulns(dependencies)
    assert len(osv_mock.fetched) == 3
    assert readings == [NOW]


async def test_record_from_the_future_does_not_push_out_a_good_one(session: AsyncSession) -> None:
    good = _record("CRITICAL", PAST)
    repo = VulnCacheRepository(session, now=NOW)
    assert await repo.upsert_many([good, _record("LOW", FUTURE)]) == 1
    assert await repo.upsert_many([_record("LOW", FUTURE)]) == 0
    assert (await repo.get_many(["ADV"]))["ADV"].data == good


async def test_older_record_never_replaces_one_dated_exactly_now(session: AsyncSession) -> None:
    newest = _record("CRITICAL", NOW.isoformat())
    repo = VulnCacheRepository(session, now=NOW)
    await repo.upsert_many([newest])
    await repo.upsert_many([_record("LOW", PAST)])
    assert (await repo.get_many(["ADV"]))["ADV"].data == newest
