"""Unexpected OSV responses end to end (F15a): never a clean report, never a failed scan because of
one advisory.
"""

import json
import random
from datetime import datetime
from typing import Any

import httpx
import pytest
from sqlalchemy import insert, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.types import JsonObject
from app.db.models import OsvVulnerability
from tests.integration.osv_mock import OsvMock
from tests.osv_fixtures import OSV_FIXTURES, load_osv
from tests.unit.test_advisory_mutations import mutate

pytestmark = pytest.mark.integration

type Sessions = async_sessionmaker[AsyncSession]

SCANS = "/api/v1/scans"
MODIFIED = "2026-01-01T00:00:00Z"
WARNING = "advisory details could not be read, reported as unknown: "


def _record(vuln_id: str, label: str = "HIGH", **extra: object) -> JsonObject:
    events = [{"introduced": "0"}, {"fixed": "2.0"}]
    return {
        "id": vuln_id,
        "modified": MODIFIED,
        "summary": f"about {vuln_id}",
        "database_specific": {"severity": label},
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "pkg"},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
        ],
        **extra,
    }


async def _post(api: httpx.AsyncClient) -> httpx.Response:
    return await api.post(SCANS, files={"file": ("requirements.txt", b"pkg==1.0\n")})


async def _completed(api: httpx.AsyncClient) -> dict[str, Any]:
    """Post the manifest; the scan completes, and GET returns the same report."""
    resp = await _post(api)
    assert resp.status_code == 201, resp.text[:500]
    body: dict[str, Any] = resp.json()
    assert body["status"] == "completed"
    assert (await api.get(f"{SCANS}/{body['id']}")).content == resp.content
    return body


async def _cached_ids(sessions: Sessions) -> list[str]:
    async with sessions() as session:
        return sorted(await session.scalars(select(OsvVulnerability.id)))


async def test_good_and_bad_advisories_in_one_scan(
    api: httpx.AsyncClient, osv_mock: OsvMock, sessions: Sessions
) -> None:
    good = {"GOOD-1": "CRITICAL", "GOOD-2": "HIGH", "GOOD-3": "LOW"}
    bad = {
        "BAD-1-json": b"<html>oops</html>",
        "BAD-2-utf8": b'{"id": "\xff"}',
        "BAD-3-nested": b"[" * 200_000,
        "BAD-4-digits": b'{"a": ' + b"9" * 5_000 + b"}",
        "BAD-5-nan": json.dumps(_record("BAD-5-nan", a=float("nan"))).encode(),
        "BAD-6-shape": b"[]",
        "BAD-7-other": json.dumps(_record("GOOD-1")).encode(),
        "BAD-8-nul": json.dumps(_record("BAD-8-nul", details="a\x00b")).encode(),
        "BAD-9-size": json.dumps(_record("BAD-9-size", details="x" * 2 * 1024 * 1024)).encode(),
    }
    osv_mock.add("PyPI", "pkg", "1.0", *(_record(i, label) for i, label in good.items()))
    osv_mock.results[("PyPI", "pkg", "1.0")] += [
        {"id": vuln_id, "modified": MODIFIED} for vuln_id in [*bad, "GONE"]
    ]
    osv_mock.bodies = bad
    osv_mock.missing.add("GONE")

    body = await _completed(api)

    [package] = body["packages"]
    findings = {f["id"]: f for f in package["findings"]}
    assert set(findings) == {*good, *bad, "GONE"}
    for vuln_id, label in good.items():
        finding = findings[vuln_id]
        assert (finding["severity"], finding["recommended_fix"]) == (label.lower(), "2.0")
    for vuln_id in [*bad, "GONE"]:
        finding = findings[vuln_id]
        assert (finding["severity"], finding["severity_source"]) == ("unknown", "unavailable")
        assert (finding["summary"], finding["fix_available"]) == ("details unavailable", None)
    assert body["warnings"] == [WARNING + ", ".join(sorted(bad))]  # a 404 gives no warning
    counts = body["summary"]["findings_by_severity"]
    assert (counts["critical"], counts["high"], counts["low"]) == (1, 1, 1)
    assert counts["unknown"] == len(bad) + 1
    assert await _cached_ids(sessions) == sorted(good)

    osv_mock.fetched.clear()
    again = await _completed(api)  # only the bad ones are asked for again
    assert sorted(osv_mock.fetched) == sorted([*bad, "GONE"])
    assert again["packages"] == body["packages"]


async def test_unreadable_advisory_is_used_and_cached_once_it_can_be_read(
    api: httpx.AsyncClient, osv_mock: OsvMock, sessions: Sessions
) -> None:
    osv_mock.add("PyPI", "pkg", "1.0", _record("ADV"))
    osv_mock.bodies["ADV"] = b"{"
    first = await _completed(api)
    assert first["packages"][0]["findings"][0]["severity"] == "unknown"
    del osv_mock.bodies["ADV"]
    second = await _completed(api)
    assert second["packages"][0]["findings"][0]["severity"] == "high"
    assert second["warnings"] == []
    assert await _cached_ids(sessions) == ["ADV"]


@pytest.mark.parametrize(
    "item",
    [
        {"error": "internal"},
        {"vulns": [{"id": "", "modified": MODIFIED}]},
        {"vulns": [{"id": "X" * 5_000, "modified": MODIFIED}]},
        {"vulns": [{"id": "X\x00", "modified": MODIFIED}]},
    ],
    ids=["error", "empty-id", "long-id", "nul-id"],
)
async def test_unreadable_batch_fails_the_scan(
    api: httpx.AsyncClient, osv_mock: OsvMock, item: JsonObject
) -> None:
    osv_mock.querybatch.mock(return_value=httpx.Response(200, json={"results": [item]}))
    resp = await _post(api)
    assert resp.status_code == 502, resp.text[:500]
    scan = (await api.get(f"{SCANS}/{resp.json()['scan_id']}")).json()
    assert (scan["status"], scan["summary"], scan["packages"]) == ("failed", None, [])


async def test_longest_advisory_id_fits_every_index(
    api: httpx.AsyncClient, osv_mock: OsvMock, sessions: Sessions
) -> None:
    """Random four-byte characters, because PostgreSQL compresses repeated ones."""
    rng = random.Random(1)  # noqa: S311
    vuln_id = "".join(chr(rng.randrange(0x10000, 0x110000)) for _ in range(255))
    record = _record(vuln_id)
    osv_mock.add("PyPI", "pkg", "1.0", record)
    osv_mock.details.mock(return_value=httpx.Response(200, json=record))
    body = await _completed(api)
    assert [f["id"] for f in body["packages"][0]["findings"]] == [vuln_id]
    assert await _cached_ids(sessions) == [vuln_id]


async def test_fixed_version_with_5000_digits_keeps_the_finding(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    record = _record("ADV")
    record["affected"][0]["ranges"][0]["events"][1]["fixed"] = "9" * 5_000
    osv_mock.add("PyPI", "pkg", "1.0", record)
    body = await _completed(api)
    [finding] = body["packages"][0]["findings"]
    assert (finding["severity"], finding["fix_available"]) == ("high", None)
    [warning] = body["warnings"]
    assert "can't be compared with installed '1.0'" in warning


@pytest.mark.parametrize("cached_modified", [MODIFIED, "2026-02-01T00:00:00Z"])
async def test_cached_record_with_another_id_is_fetched_again_and_replaced(
    api: httpx.AsyncClient, osv_mock: OsvMock, sessions: Sessions, cached_modified: str
) -> None:
    """Also when the wrong record looks newer; otherwise every scan would fetch it again."""
    osv_mock.add("PyPI", "pkg", "1.0", _record("ADV", "CRITICAL"))
    async with sessions.begin() as session:
        await session.execute(
            insert(OsvVulnerability).values(
                id="ADV",
                modified=datetime.fromisoformat(cached_modified),
                data=_record("OTHER", "LOW", modified=cached_modified),
            )
        )
    body = await _completed(api)
    assert body["packages"][0]["findings"][0]["severity"] == "critical"
    assert osv_mock.fetched == ["ADV"]

    osv_mock.fetched.clear()
    assert (await _completed(api))["packages"] == body["packages"]
    assert osv_mock.fetched == []


async def test_mutated_advisories_never_fail_a_scan(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    """Everything that is read must also be accepted by PostgreSQL."""
    rng = random.Random(15)  # noqa: S311
    names = sorted(path.name for path in (OSV_FIXTURES / "vulns").glob("*.json"))
    for number in range(300):
        vuln_id = f"M-{number:03}"
        record = {**mutate(load_osv(f"vulns/{rng.choice(names)}"), rng), "id": vuln_id}
        # Unrelated ids, so that no finding is merged into another one.
        if isinstance(aliases := record.get("aliases"), list):
            record["aliases"] = [f"{vuln_id}-{a}" if isinstance(a, str) else a for a in aliases]
        record.pop("withdrawn", None)
        osv_mock.bodies[vuln_id] = json.dumps(record).encode()
    osv_mock.add_ids("PyPI", "requests", "2.31.0", *((i, MODIFIED) for i in osv_mock.bodies))

    resp = await api.post(SCANS, files={"file": ("requirements.txt", b"requests==2.31.0\n")})

    assert resp.status_code == 201, resp.text[:500]
    [package] = resp.json()["packages"]
    assert sorted(f["id"] for f in package["findings"]) == sorted(osv_mock.bodies)
    sources = {f["severity_source"] for f in package["findings"]}
    assert {"cvss", "unavailable"} <= sources
