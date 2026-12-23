"""Advisories are loaded and fetched in chunks, and only what the report needs is kept (F15b)."""

from collections.abc import Sequence

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.clients.osv import OsvClient, VulnDetails
from app.clients.retry import Deadline
from app.core.config import Settings
from app.core.types import JsonObject
from app.db.models import OsvVulnerability
from app.parsers.registry import default_registry
from app.repositories import VulnCacheRepository
from app.services.osv_service import OsvService
from app.services.scan_service import ScanService
from tests.conftest import OSV_TEST_BASE_URL
from tests.integration.osv_mock import OsvMock

pytestmark = pytest.mark.integration

type Sessions = async_sessionmaker[AsyncSession]
MODIFIED = "2026-01-01T00:00:00Z"
CHUNK = "app.services.osv_service._CHUNK"


def _record(number: int, **extra: object) -> JsonObject:
    events = [{"introduced": "0"}, {"fixed": f"2.{number}"}]
    entry = {
        "package": {"ecosystem": "PyPI", "name": "pkg"},
        "ranges": [{"type": "ECOSYSTEM", "events": events}],
        "versions": ["1.0"],
    }
    return {
        "id": f"ADV-{number:02}",
        "modified": MODIFIED,
        "details": f"about {number}\nmore",
        "affected": [entry, {**entry, "package": {"ecosystem": "PyPI", "name": "other"}}],
        **extra,
    }


class Spy(OsvClient):
    def __init__(self, http: httpx.AsyncClient, settings: Settings) -> None:
        super().__init__(http, settings)
        self.chunks: list[int] = []
        self.deadlines: set[int] = set()

    async def get_vulns(
        self, vuln_ids: Sequence[str], *, deadline: Deadline | None = None
    ) -> VulnDetails:
        self.chunks.append(len(vuln_ids))
        self.deadlines.add(id(deadline))
        return await super().get_vulns(vuln_ids, deadline=deadline)


@pytest.mark.parametrize("size", [1, 3, 4, 1000])
async def test_chunk_size_does_not_change_the_report(
    settings: Settings,
    sessions: Sessions,
    osv_mock: OsvMock,
    monkeypatch: pytest.MonkeyPatch,
    size: int,
) -> None:
    """Cached, stale, new, withdrawn, missing and unreadable advisories, spread over the chunks."""
    withdrawn = {"withdrawn": "2026-01-02T00:00:00Z"}
    records = [
        _record(i, **(withdrawn if i in (3, 8) else {}), aliases=[f"CVE-{i // 2}"])
        for i in range(12)
    ]
    osv_mock.add("PyPI", "pkg", "1.0", *records)
    osv_mock.add("PyPI", "other", "1.0", *records[2:5])
    osv_mock.missing.add("ADV-05")
    osv_mock.bodies["ADV-07"] = b"{"
    async with sessions.begin() as session:
        old = {"modified": "2025-01-01T00:00:00Z", "summary": "stale"}
        await VulnCacheRepository(session).upsert_many(
            [records[0], records[3], records[10], {**records[4], **old}]
        )
    loaded: list[int] = []
    original = VulnCacheRepository.get_many

    async def get_many(
        self: VulnCacheRepository, ids: Sequence[str]
    ) -> dict[str, OsvVulnerability]:
        loaded.append(len(ids))
        return await original(self, ids)

    monkeypatch.setattr(VulnCacheRepository, "get_many", get_many)
    monkeypatch.setattr(CHUNK, size)
    async with httpx.AsyncClient(base_url=OSV_TEST_BASE_URL) as http:
        client = Spy(http, settings)
        service = ScanService(sessions, OsvService(client, sessions), settings)
        report = await service.create_scan(b"pkg==1.0\nother==1.0\n", filename="requirements.txt")

    pkg, other = report.packages
    assert [(f.id, f.aliases, f.summary, f.recommended_fix) for f in pkg.findings] == [
        ("ADV-00", ["ADV-01", "CVE-0"], "about 0", "2.0"),
        ("ADV-02", ["CVE-1"], "about 2", "2.2"),
        ("ADV-04", ["CVE-2"], "about 4", "2.4"),
        ("ADV-05", [], "details unavailable", None),
        ("ADV-06", ["CVE-3"], "about 6", "2.6"),
        ("ADV-07", [], "details unavailable", None),
        ("ADV-09", ["CVE-4"], "about 9", "2.9"),
        ("ADV-10", ["ADV-11", "CVE-5"], "about 10", "2.10"),
    ]
    assert [f.id for f in other.findings] == ["ADV-02", "ADV-04"]
    assert [f.fixed_versions for f in other.findings] == [["2.2"], ["2.4"]]
    assert report.warnings == [
        "ignored withdrawn advisories: ADV-03, ADV-08",
        "advisory details could not be read, reported as unknown: ADV-07",
    ]
    assert (sum(loaded), max(loaded)) == (12, min(size, 12))
    assert (sum(client.chunks), max(client.chunks)) == (9, min(size, 9))
    assert len(client.deadlines) == 1
    assert sorted(osv_mock.fetched) == [f"ADV-{i:02}" for i in (1, 2, 4, 5, 6, 7, 8, 9, 11)]


async def test_full_records_are_cached_but_not_kept(
    settings: Settings, sessions: Sessions, osv_mock: OsvMock
) -> None:
    record = _record(1)
    osv_mock.add("PyPI", "pkg", "1.0", record)
    deps = default_registry.parse(b"pkg==1.0\n", filename="requirements.txt").dependencies
    async with httpx.AsyncClient(base_url=OSV_TEST_BASE_URL) as http:
        service = OsvService(OsvClient(http, settings), sessions)
        fetched = await service.find_vulns(deps)
        cached = await service.find_vulns(deps)
    assert osv_mock.fetched == ["ADV-01"]
    assert fetched == cached
    [kept] = fetched.records.values()
    assert set(kept) == {"id", "summary", "affected"}
    [entry] = kept["affected"]
    assert set(entry) == {"package", "ranges"}
    async with sessions() as session:
        row = await session.get(OsvVulnerability, "ADV-01")
        assert row is not None
        assert row.data == record
