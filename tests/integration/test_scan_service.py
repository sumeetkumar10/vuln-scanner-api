"""ScanService / OsvService behaviour that is easier to drive below the HTTP layer."""

import asyncio
import math
import uuid
from collections.abc import AsyncIterator, Sequence

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.clients.osv import OsvClient, OsvQuery, VulnDetails, VulnRef
from app.clients.retry import Deadline
from app.core.config import Settings
from app.core.types import JsonObject, ScanStatus
from app.db.models import Scan
from app.parsers.base import ParsedDependency
from app.parsers.registry import default_registry
from app.services.osv_service import OsvService
from app.services.scan_service import ScanService
from tests.conftest import OSV_TEST_BASE_URL
from tests.integration.osv_mock import OsvMock
from tests.osv_fixtures import load_vuln

pytestmark = pytest.mark.integration

REQUESTS = b"requests==2.31.0\n"


@pytest.fixture
async def http() -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(base_url=OSV_TEST_BASE_URL) as client:
        yield client


@pytest.fixture
def service(
    http: httpx.AsyncClient, settings: Settings, sessions: async_sessionmaker[AsyncSession]
) -> ScanService:
    return ScanService(sessions, OsvService(OsvClient(http, settings), sessions), settings)


async def _only_scan(sessions: async_sessionmaker[AsyncSession]) -> Scan:
    async with sessions() as session:
        return (await session.execute(select(Scan))).scalar_one()


def _deps(content: bytes) -> list[ParsedDependency]:
    return default_registry.parse(content, filename="requirements.txt").dependencies


# ------------------------------------------------------------------ cancellation


async def _start_and_hang(service: ScanService, osv_mock: OsvMock) -> asyncio.Task[object]:
    started = asyncio.Event()

    async def hang(_: httpx.Request) -> None:
        started.set()
        await asyncio.sleep(3600)

    osv_mock.before_querybatch = hang
    task: asyncio.Task[object] = asyncio.create_task(
        service.create_scan(REQUESTS, filename="requirements.txt")
    )
    await asyncio.wait_for(started.wait(), 5)
    return task


async def test_cancelled_scan_is_marked_failed(
    service: ScanService, osv_mock: OsvMock, sessions: async_sessionmaker[AsyncSession]
) -> None:
    task = await _start_and_hang(service, osv_mock)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    scan = await _only_scan(sessions)
    assert (scan.status, scan.error) == (ScanStatus.FAILED, "cancelled")
    assert scan.completed_at is not None


async def test_second_cancel_cannot_interrupt_marking_failed(
    service: ScanService,
    osv_mock: OsvMock,
    sessions: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The update runs under asyncio.shield, so it finishes even if cancelled again."""
    marking = asyncio.Event()
    marked = asyncio.Event()  # set only after the whole update (incl. commit) finished
    original = service._mark_failed

    async def slow_mark_failed(scan_id: uuid.UUID, reason: str) -> None:
        marking.set()
        await asyncio.sleep(0.1)  # without the shield, the second cancel lands here
        await original(scan_id, reason)
        marked.set()

    monkeypatch.setattr(service, "_mark_failed", slow_mark_failed)
    task = await _start_and_hang(service, osv_mock)
    task.cancel()
    await asyncio.wait_for(marking.wait(), 5)
    task.cancel()  # a second cancellation while the scan is being marked failed
    with pytest.raises(asyncio.CancelledError):
        await task

    await asyncio.wait_for(marked.wait(), 5)
    scan = await _only_scan(sessions)
    assert (scan.status, scan.error) == (ScanStatus.FAILED, "cancelled")


# ------------------------------------------------------------------ OsvService


class SpyClient(OsvClient):
    """Real client (respx-mocked transport) that records the deadline of each call."""

    def __init__(self, http: httpx.AsyncClient, settings: Settings) -> None:
        super().__init__(http, settings)
        self.deadlines: list[Deadline | None] = []
        self.detail_ids: list[list[str]] = []

    async def query_batch(
        self, queries: Sequence[OsvQuery], *, deadline: Deadline | None = None
    ) -> list[list[VulnRef]]:
        self.deadlines.append(deadline)
        return await super().query_batch(queries, deadline=deadline)

    async def get_vulns(
        self, vuln_ids: Sequence[str], *, deadline: Deadline | None = None
    ) -> VulnDetails:
        self.deadlines.append(deadline)
        self.detail_ids.append(list(vuln_ids))
        return await super().get_vulns(vuln_ids, deadline=deadline)


async def test_querybatch_and_details_share_one_deadline(
    http: httpx.AsyncClient,
    settings: Settings,
    sessions: async_sessionmaker[AsyncSession],
    osv_mock: OsvMock,
) -> None:
    client = SpyClient(http, settings)
    result = await OsvService(client, sessions).find_vulns(_deps(REQUESTS))

    first, second = client.deadlines
    assert first is not None
    assert second is first
    assert first.seconds == settings.osv_total_timeout
    assert len(result.vuln_ids[0]) == 6


async def test_all_cache_hits_make_no_detail_requests(
    http: httpx.AsyncClient,
    settings: Settings,
    sessions: async_sessionmaker[AsyncSession],
    osv_mock: OsvMock,
) -> None:
    service = OsvService(SpyClient(http, settings), sessions)
    await service.find_vulns(_deps(REQUESTS))
    osv_mock.fetched.clear()

    client = SpyClient(http, settings)
    result = await OsvService(client, sessions).find_vulns(_deps(REQUESTS))

    assert client.detail_ids == [[]]
    assert osv_mock.fetched == []
    assert len(result.records) == 6


async def test_result_separates_withdrawn_and_unavailable(
    http: httpx.AsyncClient,
    settings: Settings,
    sessions: async_sessionmaker[AsyncSession],
    osv_mock: OsvMock,
) -> None:
    withdrawn = load_vuln("GHSA-27h2-hvpr-p74q")
    kept = load_vuln("GHSA-9hjg-9r4m-mvj7")
    osv_mock.add("PyPI", "requests", "2.31.0", kept, withdrawn)
    osv_mock.results[("PyPI", "requests", "2.31.0")].append(
        {"id": "GHSA-gone-gone-gone", "modified": "2026-01-01T00:00:00Z"}
    )
    osv_mock.missing.add("GHSA-gone-gone-gone")

    result = await OsvService(OsvClient(http, settings), sessions).find_vulns(_deps(REQUESTS))

    assert result.vuln_ids == [[kept["id"], "GHSA-gone-gone-gone"]]
    assert set(result.records) == {kept["id"]}
    assert result.unavailable == {"GHSA-gone-gone-gone"}
    assert result.withdrawn == [withdrawn["id"]]


async def test_no_pinned_dependencies_means_no_osv_calls(
    http: httpx.AsyncClient,
    settings: Settings,
    sessions: async_sessionmaker[AsyncSession],
    osv_mock: OsvMock,
) -> None:
    client = SpyClient(http, settings)
    result = await OsvService(client, sessions).find_vulns([])
    assert (result.vuln_ids, client.deadlines) == ([], [])
    assert not osv_mock.querybatch.called


def _advisory(vuln_id: str, name: str) -> JsonObject:
    events = [{"introduced": "0"}, {"last_affected": "2.6.0"}]
    return {
        "id": vuln_id,
        "modified": "2026-01-01T00:00:00Z",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": name},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
        ],
    }


@pytest.mark.parametrize("batch_size", [1, 2, 3, 1000])
async def test_builds_of_one_version_each_get_their_own_findings(
    http: httpx.AsyncClient,
    settings: Settings,
    sessions: async_sessionmaker[AsyncSession],
    osv_mock: OsvMock,
    batch_size: int,
) -> None:
    """Three builds send the same query; other packages in between expose a wrong mapping."""
    osv_mock.add("PyPI", "torch", "2.6.0", _advisory("GHSA-torch", "torch"))
    osv_mock.add("PyPI", "alpha", "1.0", _advisory("GHSA-alpha", "alpha"))
    osv_mock.add("PyPI", "beta", "1.0", _advisory("GHSA-beta", "beta"))
    small = settings.model_copy(update={"osv_batch_size": batch_size})
    service = ScanService(sessions, OsvService(OsvClient(http, small), sessions), small)
    content = (
        b"torch==2.6.0+cu118\nalpha==1.0\ntorch==2.6.0+cpu\nclean==1.0\nbeta==1.0\ntorch==2.6.0\n"
    )

    report = await service.create_scan(content, filename="requirements.txt")

    assert osv_mock.queries == [
        ("PyPI", "torch", "2.6.0"),
        ("PyPI", "alpha", "1.0"),
        ("PyPI", "torch", "2.6.0"),
        ("PyPI", "clean", "1.0"),
        ("PyPI", "beta", "1.0"),
        ("PyPI", "torch", "2.6.0"),
    ]
    assert osv_mock.querybatch.call_count == math.ceil(6 / batch_size)
    found = {(p.name, p.version): [f.id for f in p.findings] for p in report.packages}
    assert len(report.packages) == 6
    assert found == {
        ("torch", "2.6.0+cu118"): ["GHSA-torch"],
        ("torch", "2.6.0+cpu"): ["GHSA-torch"],
        ("torch", "2.6.0"): ["GHSA-torch"],
        ("alpha", "1.0"): ["GHSA-alpha"],
        ("beta", "1.0"): ["GHSA-beta"],
        ("clean", "1.0"): [],
    }
