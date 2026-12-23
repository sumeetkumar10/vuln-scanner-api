"""Findings limits end to end (F9): a small upload can't create a huge scan."""

import asyncio
import json
import threading
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.deps import get_app_settings
from app.core.config import Settings
from app.core.types import JsonObject
from app.db.models import Finding, OsvVulnerability
from tests.integration.osv_mock import OsvMock

pytestmark = pytest.mark.integration

SCANS = "/api/v1/scans"
MODIFIED = "2026-01-01T00:00:00Z"
FINDINGS = 4
MATCHES = 3 * FINDINGS


@pytest.fixture
async def small(api_app: FastAPI, api: httpx.AsyncClient, settings: Settings) -> httpx.AsyncClient:
    """The API with a findings limit of 4, so a match limit of 12."""
    limited = settings.model_copy(update={"max_findings_per_scan": FINDINGS})
    api_app.dependency_overrides[get_app_settings] = lambda: limited
    return api


def _record(vuln_id: str, *aliases: str, **extra: str) -> JsonObject:
    return {"id": vuln_id, "modified": MODIFIED, "aliases": list(aliases), "summary": "s", **extra}


async def _post(api: httpx.AsyncClient, content: str) -> httpx.Response:
    return await api.post(SCANS, files={"file": ("requirements.txt", content.encode())})


async def _count(sessions: async_sessionmaker[AsyncSession], model: type[Any]) -> int:
    async with sessions() as session:
        return (await session.execute(select(func.count()).select_from(model))).scalar_one()


async def _assert_failed(
    api: httpx.AsyncClient, resp: httpx.Response, reason: str
) -> dict[str, Any]:
    """413 problem+json with scan_id, and GET returns the failed scan without any packages."""
    assert resp.status_code == 413, resp.text[:500]
    assert resp.headers["content-type"] == "application/problem+json"
    problem = resp.json()
    assert problem["title"] == "Too many findings"
    assert reason in problem["detail"]
    got = await api.get(f"{SCANS}/{problem['scan_id']}")
    assert got.status_code == 200
    scan: dict[str, Any] = got.json()
    assert scan["status"] == "failed"
    assert scan["error"] == problem["detail"]
    assert scan["completed_at"] is not None
    assert (scan["summary"], scan["packages"]) == (None, [])
    return scan


async def test_200_spellings_of_one_version_give_one_package(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    osv_mock.add("PyPI", "many", "1", *(_record(f"M-{i:02}") for i in range(50)))
    content = "".join(f"many=={v}1{'.0' * i}\n" for v in ("", "v") for i in range(100))
    resp = await _post(api, content)
    assert resp.status_code == 201, resp.text[:500]
    [package] = resp.json()["packages"]
    assert (package["version"], package["raw_spec"]) == ("1", "many==1")
    assert len(package["findings"]) == 50
    assert osv_mock.queries == [("PyPI", "many", "1")]


async def test_exactly_at_the_findings_limit(small: httpx.AsyncClient, osv_mock: OsvMock) -> None:
    osv_mock.add("PyPI", "a", "1", _record("A-1"), _record("A-2"))
    osv_mock.add("PyPI", "b", "1", _record("A-1"), _record("A-2"))
    resp = await _post(small, "a==1\nb==1\n")
    assert resp.status_code == 201, resp.text[:500]
    assert sum(len(p["findings"]) for p in resp.json()["packages"]) == FINDINGS
    assert (await small.get(f"{SCANS}/{resp.json()['id']}")).content == resp.content


async def test_one_over_the_findings_limit_fails_the_scan(
    small: httpx.AsyncClient, osv_mock: OsvMock, sessions: async_sessionmaker[AsyncSession]
) -> None:
    osv_mock.add("PyPI", "a", "1", _record("A-1"), _record("A-2"))
    osv_mock.add("PyPI", "b", "1", _record("A-1"), _record("A-2"), _record("A-3"))
    resp = await _post(small, "-r other.txt\na==1\nb==1\n")
    scan = await _assert_failed(small, resp, "more than 4 findings")
    assert "skipped include 'other.txt'" in scan["warnings"][0]
    assert await _count(sessions, Finding) == 0  # nothing is saved in part


async def test_ids_of_one_issue_count_as_one_finding(
    small: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    """Exactly at both limits: 12 matches, three ids for each of the 4 issues."""
    records = [
        _record(f"{source}-{issue}", f"CVE-{issue}")
        for issue in range(FINDINGS)
        for source in ("GHSA", "PYSEC", "OSV")
    ]
    assert len(records) == MATCHES
    osv_mock.add("PyPI", "a", "1", *records)
    resp = await _post(small, "a==1\n")
    assert resp.status_code == 201, resp.text[:500]
    [package] = resp.json()["packages"]
    assert [f["id"] for f in package["findings"]] == [f"GHSA-{i}" for i in range(FINDINGS)]


async def test_withdrawn_advisories_do_not_count_as_findings(
    small: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    withdrawn = [_record(f"W-{i}", withdrawn=MODIFIED) for i in range(MATCHES - FINDINGS)]
    osv_mock.add("PyPI", "a", "1", *(_record(f"A-{i}") for i in range(FINDINGS)), *withdrawn)
    resp = await _post(small, "a==1\n")
    assert resp.status_code == 201, resp.text[:500]
    assert len(resp.json()["packages"][0]["findings"]) == FINDINGS


async def test_one_over_the_match_limit_stops_before_any_details(
    small: httpx.AsyncClient, osv_mock: OsvMock, sessions: async_sessionmaker[AsyncSession]
) -> None:
    osv_mock.add("PyPI", "a", "1", *(_record(f"A-{i}") for i in range(MATCHES + 1)))
    resp = await _post(small, "a==1\n")
    await _assert_failed(small, resp, "more than 12 matches")
    assert osv_mock.fetched == []
    assert await _count(sessions, OsvVulnerability) == 0


async def test_many_local_versions_of_one_package(
    small: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    """They are different packages, so they aren't merged: the limits have to stop them."""
    osv_mock.add("PyPI", "many", "1", _record("A-1"), _record("A-2"))
    lines = [f"many==1+b{i}\n" for i in range(7)]
    ok = await _post(small, "".join(lines[:2]))
    assert ok.status_code == 201, ok.text[:500]
    assert [p["version"] for p in ok.json()["packages"]] == ["1+b0", "1+b1"]
    await _assert_failed(small, await _post(small, "".join(lines[:3])), "more than 4 findings")
    osv_mock.fetched.clear()
    await _assert_failed(small, await _post(small, "".join(lines)), "more than 12 matches")
    assert osv_mock.fetched == []


async def test_default_limits_stop_5000_local_versions(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    """50 advisories each would be 250,000 findings from an 80 KB upload."""
    osv_mock.add("PyPI", "many", "1", *(_record(f"M-{i:02}") for i in range(50)))
    resp = await _post(api, "".join(f"many==1+b{i}\n" for i in range(5_000)))
    await _assert_failed(api, resp, "more than 30000 matches")
    assert osv_mock.querybatch.call_count == 1  # the other four chunks are never sent
    assert osv_mock.fetched == []


async def test_paging_past_the_match_limit_stops_partway(
    small: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    def page(request: httpx.Request) -> httpx.Response:
        [query] = json.loads(request.content)["queries"]
        number = int(query.get("page_token", "0"))
        refs = [{"id": f"P{number}-{i}", "modified": MODIFIED} for i in range(5)]
        result = {"vulns": refs, "next_page_token": str(number + 1)}
        return httpx.Response(200, json={"results": [result]})

    osv_mock.querybatch.mock(side_effect=page)
    resp = await _post(small, "a==1\n")
    await _assert_failed(small, resp, "more than 12 matches")
    assert osv_mock.querybatch.call_count == 3  # 5, 10, then 15 matches
    assert osv_mock.fetched == []


@pytest.mark.parametrize(
    "function", ["dedupe_by_alias", "build_report"], ids=["findings", "report"]
)
async def test_healthz_answers_while_a_scan_is_calculated(
    api: httpx.AsyncClient, osv_mock: OsvMock, monkeypatch: pytest.MonkeyPatch, function: str
) -> None:
    started, answered = threading.Event(), threading.Event()
    in_time: list[bool] = []
    target = f"app.services.scan_service.{function}"
    real: Callable[..., object] = pytest.importorskip("app.services.scan_service").__dict__[
        function
    ]

    def slow(*args: object) -> object:
        started.set()
        in_time.append(answered.wait(5))  # on the event loop this could only time out
        return real(*args)

    async def check(request: asyncio.Task[httpx.Response], status: int) -> httpx.Response:
        async with asyncio.timeout(20):
            assert await asyncio.to_thread(started.wait, 10)
            assert (await api.get("/healthz")).status_code == 200
            answered.set()
            response = await request
        assert response.status_code == status
        return response

    osv_mock.add("PyPI", "a", "1", _record("A-1"))
    monkeypatch.setattr(target, slow)
    posted = await check(asyncio.create_task(_post(api, "a==1\n")), 201)
    if function == "build_report":
        started.clear()
        answered.clear()
        url = f"{SCANS}/{posted.json()['id']}"
        got = await check(asyncio.create_task(api.get(url)), 200)
        assert got.content == posted.content
    assert set(in_time) == {True}
