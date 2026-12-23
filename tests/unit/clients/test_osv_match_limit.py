"""query_batch stops once OSV has listed too many package/advisory matches (F9)."""

import json

import httpx
import pytest
import respx

from app.clients.osv import OsvQuery
from app.core.errors import AppError
from tests.conftest import OSV_TEST_BASE_URL
from tests.unit.clients.conftest import FakeSleep, make_osv

QB = f"{OSV_TEST_BASE_URL}/v1/querybatch"
MODIFIED = "2026-01-01T00:00:00Z"
# The match limit is three times the findings limit.
FINDINGS, MATCHES = 2, 6


def _refs(*ids: str) -> list[dict[str, str]]:
    return [{"id": i, "modified": MODIFIED} for i in ids]


def _query(name: str) -> OsvQuery:
    return OsvQuery("PyPI", name, "1")


def _pages(*pages: list[str]) -> list[httpx.Response]:
    """Responses for a single query; every page but the last has a token."""
    last = len(pages) - 1
    return [
        httpx.Response(
            200,
            json={
                "results": [
                    {"vulns": _refs(*ids)} | ({"next_page_token": f"t{i}"} if i < last else {})
                ]
            },
        )
        for i, ids in enumerate(pages)
    ]


async def test_exactly_at_the_limit(
    http: httpx.AsyncClient, fake_sleep: FakeSleep, respx_mock: respx.MockRouter
) -> None:
    osv = make_osv(http, fake_sleep, max_findings_per_scan=FINDINGS)
    results = [{"vulns": _refs("A", "B", "C")}, {"vulns": _refs("A", "B", "C")}]
    respx_mock.post(QB).respond(json={"results": results})
    found = await osv.query_batch([_query("a"), _query("b")])
    assert sum(map(len, found)) == MATCHES


async def test_one_over_the_limit(
    http: httpx.AsyncClient, fake_sleep: FakeSleep, respx_mock: respx.MockRouter
) -> None:
    osv = make_osv(http, fake_sleep, max_findings_per_scan=FINDINGS)
    results = [{"vulns": _refs("A", "B", "C")}, {"vulns": _refs("A", "B", "C", "D")}]
    respx_mock.post(QB).respond(json={"results": results})
    with pytest.raises(AppError, match="more than 6 matches") as caught:
        await osv.query_batch([_query("a"), _query("b")])
    assert caught.value.status_code == 413


async def test_paging_stops_at_the_page_that_passes_the_limit(
    http: httpx.AsyncClient, fake_sleep: FakeSleep, respx_mock: respx.MockRouter
) -> None:
    osv = make_osv(http, fake_sleep, max_findings_per_scan=FINDINGS)
    pages = _pages(["A", "B", "C"], ["D", "E", "F"], ["G"], ["H"], ["I"])
    route = respx_mock.post(QB).mock(side_effect=pages)
    with pytest.raises(AppError, match="more than 6 matches"):
        await osv.query_batch([_query("a")])
    assert route.call_count == 3


async def test_later_chunks_are_not_sent_after_the_limit(
    http: httpx.AsyncClient, fake_sleep: FakeSleep, respx_mock: respx.MockRouter
) -> None:
    osv = make_osv(http, fake_sleep, max_findings_per_scan=FINDINGS, osv_batch_size=1)

    def respond(request: httpx.Request) -> httpx.Response:
        [query] = json.loads(request.content)["queries"]
        ids = [f"{query['package']['name']}-{i}" for i in range(4)]
        return httpx.Response(200, json={"results": [{"vulns": _refs(*ids)}]})

    route = respx_mock.post(QB).mock(side_effect=respond)
    with pytest.raises(AppError, match="more than 6 matches"):
        await osv.query_batch([_query(name) for name in "abcde"])
    assert route.call_count == 2


async def test_an_id_repeated_across_pages_counts_once(
    http: httpx.AsyncClient, fake_sleep: FakeSleep, respx_mock: respx.MockRouter
) -> None:
    osv = make_osv(http, fake_sleep, max_findings_per_scan=FINDINGS)
    pages = _pages(["A", "B", "C"], ["C", "B", "A"], ["A", "D", "E", "F"])
    respx_mock.post(QB).mock(side_effect=pages)
    [found] = await osv.query_batch([_query("a")])
    assert [ref.id for ref in found] == ["A", "B", "C", "D", "E", "F"]
