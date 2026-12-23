"""Input limits end to end (F8): 413 or 422, nothing saved, and /healthz answers meanwhile."""

import asyncio
import threading

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.deps import get_app_settings
from app.core.config import Settings
from app.db.models import Scan
from app.parsers.base import ParsedManifest
from app.parsers.registry import ParserRegistry
from tests.integration.osv_mock import OsvMock

pytestmark = pytest.mark.integration

SCANS = "/api/v1/scans"
UPLOAD = 2 * 1024 * 1024


async def _post(
    api: httpx.AsyncClient, content: bytes, filename: str = "requirements.txt"
) -> httpx.Response:
    return await api.post(SCANS, files={"file": (filename, content)})


async def _scan_count(sessions: async_sessionmaker[AsyncSession]) -> int:
    async with sessions() as session:
        return (await session.execute(select(func.count()).select_from(Scan))).scalar_one()


def _lock(inner: str) -> bytes:
    return f'{{"lockfileVersion":3,"packages":{{{inner}}}}}'.encode()


@pytest.mark.parametrize(
    ("filename", "content", "status", "message"),
    [
        ("requirements.txt", b"a==1\n" * (UPLOAD // 5), 413, "more than 30000 entries"),
        ("requirements.txt", b"-r a\n" * (UPLOAD // 5), 413, "more than 30000 entries"),
        ("requirements.txt", b"-x " * (UPLOAD // 3), 422, "longer than 32768 characters"),
        (
            "package.json",
            b'{"dependencies":{' + b",".join(b'"p%d":"1"' % i for i in range(150_000)) + b"}}",
            413,
            "more than 30000 entries",
        ),
        (
            "package-lock.json",
            _lock(",".join(f'"node_modules/p{i}":{{}}' for i in range(80_000))),
            413,
            "more than 30000 entries",
        ),
    ],
    ids=["pins", "includes", "options-one-line", "package.json", "package-lock.json"],
)
async def test_full_size_hostile_upload_is_refused_and_not_saved(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    sessions: async_sessionmaker[AsyncSession],
    filename: str,
    content: bytes,
    status: int,
    message: str,
) -> None:
    assert 0.8 * UPLOAD < len(content) <= UPLOAD
    resp = await _post(api, content, filename)
    assert resp.status_code == status, resp.text[:500]
    assert resp.headers["content-type"] == "application/problem+json"
    assert message in resp.json()["detail"]
    assert await _scan_count(sessions) == 0
    assert not osv_mock.querybatch.called


async def test_healthz_answers_while_a_full_size_upload_is_parsed(
    api: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    started, answered = threading.Event(), threading.Event()
    in_time: list[bool] = []
    real_parse = ParserRegistry.parse

    def slow_parse(
        self: ParserRegistry,
        content: bytes,
        *,
        filename: str | None = None,
        format_name: str | None = None,
    ) -> ParsedManifest:
        started.set()
        in_time.append(answered.wait(5))  # on the event loop this could only time out
        return real_parse(self, content, filename=filename, format_name=format_name)

    monkeypatch.setattr(ParserRegistry, "parse", slow_parse)
    scan = asyncio.create_task(_post(api, b"a==1\n" * (UPLOAD // 5)))
    async with asyncio.timeout(20):
        assert await asyncio.to_thread(started.wait, 10)
        assert (await api.get("/healthz")).status_code == 200
        answered.set()
        assert (await scan).status_code == 413
    assert in_time == [True]


async def test_warnings_are_capped_in_post_and_get(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    resp = await _post(api, b"-r a\n" * 20_000)
    assert resp.status_code == 201, resp.text[:500]
    warnings = resp.json()["warnings"]
    assert len(warnings) == 102
    assert warnings[99].startswith("line 100: skipped include 'a'")
    assert warnings[100].endswith("so nothing was checked")
    assert warnings[101] == "19900 more warnings not shown"
    assert len(resp.content) < 20_000
    got = await api.get(f"{SCANS}/{resp.json()['id']}")
    assert got.content == resp.content


async def test_warnings_at_the_limit_and_one_over(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    at_limit = (await _post(api, b"a==1\n" + b"-r a\n" * 100)).json()["warnings"]
    assert len(at_limit) == 100
    assert at_limit[-1].startswith("line 101: skipped include")
    over = (await _post(api, b"a==1\n" + b"-r a\n" * 101)).json()["warnings"]
    assert over == [*at_limit, "1 more warning not shown"]


async def test_withdrawn_warning_is_kept_and_finding_warnings_are_counted(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    old = "2026-01-01T00:00:00Z"
    withdrawn = [{"id": f"GHSA-w{i:03}", "modified": old, "withdrawn": old} for i in range(120)]
    # No affected[] entry names the package, so this finding has its own warning.
    kept = {"id": "GHSA-kept", "modified": old, "summary": "s"}
    osv_mock.add("PyPI", "a", "1", kept, *withdrawn)
    resp = await _post(api, b"a==1\n" + b"-r a\n" * 105)
    assert resp.status_code == 201, resp.text[:500]
    body = resp.json()
    assert [f["id"] for f in body["packages"][0]["findings"]] == ["GHSA-kept"]
    assert len(body["warnings"]) == 102
    assert body["warnings"][100].startswith("ignored withdrawn advisories: GHSA-w000, GHSA-w001")
    assert body["warnings"][100].endswith("GHSA-w049 and 70 more")
    assert body["warnings"][101] == "6 more warnings not shown"  # 5 includes and the finding's


async def test_failed_scan_also_has_the_capped_warnings(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    osv_mock.querybatch.mock(side_effect=lambda _: httpx.Response(400))
    resp = await _post(api, b"a==1\n" + b"-r a\n" * 150)
    assert resp.status_code == 502
    warnings = (await api.get(f"{SCANS}/{resp.json()['scan_id']}")).json()["warnings"]
    assert len(warnings) == 101
    assert warnings[-1] == "50 more warnings not shown"


async def test_limits_come_from_the_settings(
    api_app: FastAPI, api: httpx.AsyncClient, osv_mock: OsvMock, settings: Settings
) -> None:
    small = settings.model_copy(
        update={
            "max_manifest_entries": 4,
            "max_requirement_line_length": 20,
            "max_warnings_per_scan": 1,
        }
    )
    api_app.dependency_overrides[get_app_settings] = lambda: small
    assert (await _post(api, b"a==1\n" * 4)).status_code == 201
    assert (await _post(api, b"a==1\n" * 5)).status_code == 413
    assert (await _post(api, b"a==1" + b"0" * 16)).status_code == 201
    assert (await _post(api, b"a==1" + b"0" * 17)).status_code == 422
    warnings = (await _post(api, b"a==1\n-r a\n-r b\n")).json()["warnings"]
    assert len(warnings) == 2
    assert warnings[1] == "1 more warning not shown"
