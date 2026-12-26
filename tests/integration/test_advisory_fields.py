"""Malformed advisory fields end to end (F16)."""

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import insert, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.clients.osv import OsvClient
from app.core.config import Settings
from app.core.types import JsonObject
from app.db.models import OsvVulnerability
from app.parsers.registry import default_registry
from app.services.osv_service import OsvService
from tests.conftest import OSV_TEST_BASE_URL
from tests.integration.osv_mock import OsvMock

pytestmark = pytest.mark.integration

type Sessions = async_sessionmaker[AsyncSession]

SCANS = "/api/v1/scans"
MODIFIED = "2026-01-01T00:00:00Z"
WARNING = "advisories with an invalid withdrawn date, reported as not withdrawn: "


def _record(vuln_id: str, *events: JsonObject, **extra: object) -> JsonObject:
    return {
        "id": vuln_id,
        "modified": MODIFIED,
        "database_specific": {"severity": "CRITICAL"},
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "pkg"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, *events]}],
            }
        ],
        **extra,
    }


async def _scan(api: httpx.AsyncClient) -> dict[str, Any]:
    """Post a manifest with one package; GET must return the same report."""
    resp = await api.post(SCANS, files={"file": ("requirements.txt", b"pkg==1.0\n")})
    assert resp.status_code == 201, resp.text[:500]
    body: dict[str, Any] = resp.json()
    assert (await api.get(f"{SCANS}/{body['id']}")).content == resp.content
    return body


async def _cached_ids(sessions: Sessions) -> list[str]:
    async with sessions() as session:
        return sorted(await session.scalars(select(OsvVulnerability.id)))


@pytest.mark.parametrize("value", ["false", "", "2026-01-02T00:00:00", 0, True, []], ids=repr)
async def test_invalid_withdrawn_keeps_the_finding_with_a_warning(
    api: httpx.AsyncClient, osv_mock: OsvMock, sessions: Sessions, value: object
) -> None:
    osv_mock.add("PyPI", "pkg", "1.0", _record("ADV", {"fixed": "2.0"}, withdrawn=value))
    for _ in range(2):  # not cached, so the second scan fetches it again and says the same
        body = await _scan(api)
        [finding] = body["packages"][0]["findings"]
        assert (finding["id"], finding["severity"]) == ("ADV", "critical")
        assert body["warnings"] == [WARNING + "ADV"]
        assert await _cached_ids(sessions) == []
    assert osv_mock.fetched == ["ADV", "ADV"]


async def test_invalid_withdrawn_in_a_cached_record_keeps_the_finding(
    api: httpx.AsyncClient, osv_mock: OsvMock, sessions: Sessions
) -> None:
    record = _record("ADV", {"fixed": "2.0"}, withdrawn="false")
    osv_mock.add("PyPI", "pkg", "1.0", record)
    async with sessions.begin() as session:
        await session.execute(
            insert(OsvVulnerability).values(
                id="ADV", modified=datetime.fromisoformat(MODIFIED), data=record
            )
        )
    body = await _scan(api)
    assert [f["id"] for f in body["packages"][0]["findings"]] == ["ADV"]
    assert body["warnings"] == [WARNING + "ADV"]
    assert osv_mock.fetched == []


FUTURE = "2099-01-01T00:00:00Z"


async def test_withdrawn_in_the_future_keeps_the_finding_with_a_warning(
    api: httpx.AsyncClient, osv_mock: OsvMock, sessions: Sessions
) -> None:
    osv_mock.add("PyPI", "pkg", "1.0", _record("ADV", {"fixed": "2.0"}, withdrawn=FUTURE))
    for _ in range(2):
        body = await _scan(api)
        [finding] = body["packages"][0]["findings"]
        assert (finding["id"], finding["severity"]) == ("ADV", "critical")
        assert body["warnings"] == [WARNING + "ADV"]
        assert await _cached_ids(sessions) == []
    assert osv_mock.fetched == ["ADV", "ADV"]


async def test_cached_record_withdrawn_in_the_future_keeps_the_finding(
    api: httpx.AsyncClient, osv_mock: OsvMock, sessions: Sessions
) -> None:
    """A row that an earlier version of the app saved, with the date in its column too."""
    record = _record("ADV", {"fixed": "2.0"}, withdrawn=FUTURE)
    osv_mock.add("PyPI", "pkg", "1.0", record)
    async with sessions.begin() as session:
        await session.execute(
            insert(OsvVulnerability).values(
                id="ADV",
                modified=datetime.fromisoformat(MODIFIED),
                withdrawn=datetime.fromisoformat(FUTURE),
                data=record,
            )
        )
    body = await _scan(api)
    assert [f["id"] for f in body["packages"][0]["findings"]] == ["ADV"]
    assert body["warnings"] == [WARNING + "ADV"]
    assert osv_mock.fetched == []


@pytest.mark.parametrize(
    ("after", "is_withdrawn"),
    [(timedelta(0), True), (timedelta(microseconds=1), False)],
    ids=["exactly-now", "a-microsecond-later"],
)
async def test_withdrawn_is_compared_with_the_time_of_the_scan(
    settings: Settings, osv_mock: OsvMock, sessions: Sessions, after: timedelta, is_withdrawn: bool
) -> None:
    """The clock is in the past, so a check that reads the current time instead would fail."""
    now = datetime(2026, 6, 1, 12, tzinfo=UTC)
    osv_mock.add("PyPI", "pkg", "1.0", _record("ADV", withdrawn=(now + after).isoformat()))
    dependencies = default_registry.parse(b"pkg==1.0\n", filename="requirements.txt").dependencies
    async with httpx.AsyncClient(base_url=OSV_TEST_BASE_URL) as http:
        service = OsvService(OsvClient(http, settings), sessions, clock=lambda: now)
        result = await service.find_vulns(dependencies)
    assert result.vuln_ids == ([[]] if is_withdrawn else [["ADV"]])
    assert result.withdrawn == (["ADV"] if is_withdrawn else [])
    assert result.invalid_withdrawn == ([] if is_withdrawn else ["ADV"])
    assert await _cached_ids(sessions) == (["ADV"] if is_withdrawn else [])


async def test_two_vectors_of_one_type_are_reported_with_the_higher_score(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    low = "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
    critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    severity = [{"type": "CVSS_V3", "score": vector} for vector in (low, critical)]
    osv_mock.add("PyPI", "pkg", "1.0", _record("ADV", severity=severity))
    body = await _scan(api)
    [finding] = body["packages"][0]["findings"]
    assert (finding["severity"], finding["cvss_vector"]) == ("critical", critical)
    assert body["summary"]["findings_by_severity"]["critical"] == 1


async def test_last_known_affected_range_gives_an_unknown_fix(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    """The second scan reads the record from the cache."""
    record = _record("ADV", {"fixed": "0.5"}, {"introduced": "0.8"})
    record["affected"][0]["database_specific"] = {"last_known_affected_version_range": "<= 1.2.3"}
    osv_mock.add("PyPI", "pkg", "1.0", record)
    for _ in range(2):
        [package] = (await _scan(api))["packages"]
        [finding] = package["findings"]
        assert (finding["fix_available"], finding["recommended_fix"]) == (None, None)
        assert package["unresolved_findings"] == 1
    assert osv_mock.fetched == ["ADV"]


async def test_valid_and_invalid_withdrawn_in_one_scan(
    api: httpx.AsyncClient, osv_mock: OsvMock, sessions: Sessions
) -> None:
    fix = {"fixed": "2.0"}
    osv_mock.add(
        "PyPI",
        "pkg",
        "1.0",
        _record("GOOD", fix),
        _record("NULL", fix, withdrawn=None),
        _record("GONE", fix, withdrawn=MODIFIED),
        _record("BAD-2", fix, withdrawn="soon"),
        _record("BAD-1", fix, withdrawn=1),
    )
    body = await _scan(api)
    found = sorted(f["id"] for f in body["packages"][0]["findings"])
    assert found == ["BAD-1", "BAD-2", "GOOD", "NULL"]
    assert body["warnings"] == [
        "ignored withdrawn advisories: GONE",
        WARNING + "BAD-1, BAD-2",
    ]
    assert await _cached_ids(sessions) == ["GONE", "GOOD", "NULL"]


async def test_package_fields_with_all_three_fix_states(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    osv_mock.add(
        "PyPI",
        "pkg",
        "1.0",
        _record("A-TRUE", {"fixed": "1.5"}),
        _record("B-TRUE", {"fixed": "2.0"}, {"introduced": "3.0"}, {"last_affected": "3.1"}),
        _record("C-FALSE", {"fixed": "0.5"}, {"introduced": "0.9"}),
        _record("D-NULL", {"last_affected": "1.0"}),
    )
    body = await _scan(api)
    [package] = body["packages"]
    assert [
        (f["id"], f["fix_available"], f["recommended_fix"], f["major_upgrade"])
        for f in package["findings"]
    ] == [
        ("A-TRUE", True, "1.5", False),
        ("B-TRUE", True, "2.0", True),
        ("C-FALSE", False, None, None),
        ("D-NULL", None, None, None),
    ]
    assert (package["recommended_version"], package["major_upgrade"]) == ("2.0", True)
    assert package["unresolved_findings"] == 2  # false and null
    assert body["warnings"] == []


async def test_package_with_only_unknown_fixes(api: httpx.AsyncClient, osv_mock: OsvMock) -> None:
    osv_mock.add("PyPI", "pkg", "1.0", _record("A", {"last_affected": "1.0"}))
    [package] = (await _scan(api))["packages"]
    assert (package["recommended_version"], package["major_upgrade"]) == (None, None)
    assert package["unresolved_findings"] == 1
