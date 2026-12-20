import asyncio
import json
from datetime import UTC, datetime

import httpx
import pytest
import respx

from app.clients.osv import OsvClient, OsvQuery
from app.core.config import Settings
from app.core.errors import UpstreamUnavailableError
from tests.conftest import OSV_TEST_BASE_URL
from tests.osv_fixtures import load_osv, load_vuln
from tests.unit.clients.conftest import FakeSleep, make_osv

QB = f"{OSV_TEST_BASE_URL}/v1/querybatch"
VULN = f"{OSV_TEST_BASE_URL}/v1/vulns/"

REAL_QUERIES = [
    OsvQuery("PyPI", "requests", "2.31.0"),
    OsvQuery("npm", "lodash", "4.17.20"),
    OsvQuery("npm", "minimist", "1.2.5"),
    OsvQuery("PyPI", "flask-login", "0.6.2"),
]


def _sent_queries(route: respx.Route, call: int = -1) -> list[dict[str, object]]:
    body = json.loads(route.calls[call].request.content)
    queries: list[dict[str, object]] = body["queries"]
    return queries


def _empty_results(request: httpx.Request) -> httpx.Response:
    n = len(json.loads(request.content)["queries"])
    return httpx.Response(200, json={"results": [{} for _ in range(n)]})


# ---------------------------------------------------------------- querybatch


async def test_query_batch_real_fixture(osv: OsvClient, respx_mock: respx.MockRouter) -> None:
    route = respx_mock.post(QB).respond(json=load_osv("querybatch/real_response.json"))
    results = await osv.query_batch(REAL_QUERIES)

    assert route.call_count == 1
    assert _sent_queries(route) == load_osv("querybatch/real_request.json")["queries"]
    assert [[ref.id for ref in refs] for refs in results] == [
        [
            "GHSA-9hjg-9r4m-mvj7",
            "GHSA-9wx4-h78v-vm56",
            "GHSA-gc5v-m9x4-r6x2",
            "PYSEC-2026-1872",
            "PYSEC-2026-1873",
            "PYSEC-2026-2275",
        ],
        [
            "GHSA-29mw-wpgm-hmr9",
            "GHSA-35jh-r3h4-6jhm",
            "GHSA-r5fr-rjxr-66jc",
            "GHSA-xxjr-mmjv-4gpg",
        ],
        ["GHSA-xvch-5gv4-984h"],
        [],
    ]
    # OSV sends nanosecond timestamps; they parse to timezone-aware datetimes.
    assert all(ref.modified.tzinfo is not None for refs in results for ref in refs)


async def test_query_batch_empty_input_sends_nothing(osv: OsvClient) -> None:
    assert await osv.query_batch([]) == []  # respx would fail on any request


async def test_query_batch_chunks(
    http: httpx.AsyncClient, fake_sleep: FakeSleep, respx_mock: respx.MockRouter
) -> None:
    osv = make_osv(http, fake_sleep, osv_batch_size=2)
    route = respx_mock.post(QB).mock(side_effect=_empty_results)
    queries = [OsvQuery("npm", f"pkg{i}", "1.0.0") for i in range(5)]

    assert await osv.query_batch(queries) == [[], [], [], [], []]
    assert [len(_sent_queries(route, i)) for i in range(route.call_count)] == [2, 2, 1]
    assert [q["package"] for i in range(3) for q in _sent_queries(route, i)] == [
        {"name": f"pkg{i}", "ecosystem": "npm"} for i in range(5)
    ]


async def test_query_batch_pagination(osv: OsvClient, respx_mock: respx.MockRouter) -> None:
    route = respx_mock.post(QB).mock(
        side_effect=[
            httpx.Response(200, json=load_osv("querybatch/synthetic_page1.json")),
            httpx.Response(200, json=load_osv("querybatch/synthetic_page2.json")),
        ]
    )
    lodash = OsvQuery("npm", "lodash", "4.17.20")
    minimist = OsvQuery("npm", "minimist", "1.2.5")

    results = await osv.query_batch([lodash, minimist])

    assert route.call_count == 2
    # Only the query that returned a token is re-sent, with that token.
    assert _sent_queries(route, 1) == [
        {
            "package": {"name": "lodash", "ecosystem": "npm"},
            "version": "4.17.20",
            "page_token": "page-2-token-lodash",
        }
    ]
    assert "page_token" not in _sent_queries(route, 0)[0]
    # Pages merged in order, the repeated GHSA-35jh-r3h4-6jhm kept once.
    assert [r.id for r in results[0]] == [
        "GHSA-29mw-wpgm-hmr9",
        "GHSA-35jh-r3h4-6jhm",
        "GHSA-r5fr-rjxr-66jc",
        "GHSA-xxjr-mmjv-4gpg",
    ]
    assert [r.id for r in results[1]] == ["GHSA-xvch-5gv4-984h"]
    assert results[0][0].modified == datetime(2026, 1, 10, 12, tzinfo=UTC)


async def test_query_batch_three_rounds_and_chunked_follow_ups(
    http: httpx.AsyncClient, fake_sleep: FakeSleep, respx_mock: respx.MockRouter
) -> None:
    osv = make_osv(http, fake_sleep, osv_batch_size=2)

    def respond(request: httpx.Request) -> httpx.Response:
        results = []
        for q in json.loads(request.content)["queries"]:
            name, token = q["package"]["name"], q.get("page_token")
            page = 1 if token is None else int(token.rsplit("-", 1)[1])
            result: dict[str, object] = {
                "vulns": [{"id": f"{name}-v{page}", "modified": "2026-01-01T00:00:00Z"}]
            }
            if page < 3:
                result["next_page_token"] = f"{name}-{page + 1}"
            results.append(result)
        return httpx.Response(200, json={"results": results})

    route = respx_mock.post(QB).mock(side_effect=respond)
    queries = [OsvQuery("npm", n, "1.0.0") for n in ("a", "b", "c")]

    results = await osv.query_batch(queries)

    assert [[r.id for r in refs] for refs in results] == [
        [f"{n}-v1", f"{n}-v2", f"{n}-v3"] for n in ("a", "b", "c")
    ]
    assert route.call_count == 6  # 3 rounds x 2 chunks (2 + 1 queries)


async def test_query_batch_repeated_token(osv: OsvClient, respx_mock: respx.MockRouter) -> None:
    respx_mock.post(QB).respond(json={"results": [{"next_page_token": "same"}]})
    with pytest.raises(UpstreamUnavailableError, match="repeated next_page_token"):
        await osv.query_batch([OsvQuery("npm", "a", "1.0.0")])


async def test_query_batch_page_limit(
    http: httpx.AsyncClient, fake_sleep: FakeSleep, respx_mock: respx.MockRouter
) -> None:
    osv = make_osv(http, fake_sleep, osv_max_pages=3)
    tokens = iter(range(100))
    respx_mock.post(QB).mock(
        side_effect=lambda _: httpx.Response(
            200, json={"results": [{"next_page_token": f"t{next(tokens)}"}]}
        )
    )
    with pytest.raises(UpstreamUnavailableError, match="still paginating after 3 pages"):
        await osv.query_batch([OsvQuery("npm", "a", "1.0.0")])


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ({"results": [{}, {}]}, "2 results for 1 queries"),
        ({"results": []}, "0 results for 1 queries"),
        ({"nope": 1}, "unexpected response"),
        ({"results": [{"vulns": [{"id": "X"}]}]}, "unexpected response"),
        ({"results": [{"vulns": [{"id": "X", "modified": "yesterday"}]}]}, "unexpected response"),
    ],
)
async def test_query_batch_bad_responses(
    osv: OsvClient, respx_mock: respx.MockRouter, payload: object, message: str
) -> None:
    respx_mock.post(QB).respond(json=payload)
    with pytest.raises(UpstreamUnavailableError, match=message):
        await osv.query_batch([OsvQuery("npm", "a", "1.0.0")])


async def test_query_batch_invalid_json(osv: OsvClient, respx_mock: respx.MockRouter) -> None:
    respx_mock.post(QB).respond(200, text="<html>oops</html>")
    with pytest.raises(UpstreamUnavailableError, match="unexpected response"):
        await osv.query_batch([OsvQuery("npm", "a", "1.0.0")])


async def test_query_batch_retries_then_succeeds(
    osv: OsvClient, respx_mock: respx.MockRouter, fake_sleep: FakeSleep
) -> None:
    route = respx_mock.post(QB).mock(
        side_effect=[
            httpx.Response(503),
            httpx.Response(429, headers={"Retry-After": "2"}),
            httpx.ConnectError("refused"),
            httpx.Response(200, json={"results": [{}]}),
        ]
    )
    assert await osv.query_batch([OsvQuery("npm", "a", "1.0.0")]) == [[]]
    assert route.call_count == 4
    assert fake_sleep.delays == [0.0, 2.0, 0.0]  # backoff_base=0 in test settings


async def test_query_batch_400_not_retried_and_body_not_leaked(
    osv: OsvClient, respx_mock: respx.MockRouter
) -> None:
    route = respx_mock.post(QB).respond(400, text="secret upstream detail")
    with pytest.raises(UpstreamUnavailableError) as info:
        await osv.query_batch([OsvQuery("npm", "a", "1.0.0")])
    assert info.value.detail == "OSV querybatch: HTTP 400"
    assert route.call_count == 1


async def test_query_batch_retries_exhausted(
    osv: OsvClient, respx_mock: respx.MockRouter, settings: Settings
) -> None:
    route = respx_mock.post(QB).mock(side_effect=httpx.ReadTimeout("slow"))
    with pytest.raises(UpstreamUnavailableError, match="ReadTimeout after 4 attempt"):
        await osv.query_batch([OsvQuery("npm", "a", "1.0.0")])
    assert route.call_count == settings.osv_max_retries + 1


# ---------------------------------------------------------------- deadline


async def _slow(_: httpx.Request) -> httpx.Response:
    await asyncio.sleep(5)
    return httpx.Response(200, json={"results": [{}]})


async def test_total_timeout_cuts_in_flight_request(
    http: httpx.AsyncClient, fake_sleep: FakeSleep, respx_mock: respx.MockRouter
) -> None:
    osv = make_osv(http, fake_sleep, osv_total_timeout=0.05)
    respx_mock.post(QB).mock(side_effect=_slow)
    with pytest.raises(UpstreamUnavailableError, match=r"0\.05s overall deadline"):
        await osv.query_batch([OsvQuery("npm", "a", "1.0.0")])


async def test_total_timeout_spans_chunks_and_pages(
    http: httpx.AsyncClient, respx_mock: respx.MockRouter
) -> None:
    """Each request is fast, but together they exceed the overall budget."""
    settings = Settings(
        _env_file=None,
        osv_base_url=OSV_TEST_BASE_URL,
        osv_total_timeout=0.2,
        osv_batch_size=1,
    )
    osv = OsvClient(http, settings)

    async def fast(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.03)
        return _empty_results(request)

    route = respx_mock.post(QB).mock(side_effect=fast)
    with pytest.raises(UpstreamUnavailableError, match="overall deadline"):
        await osv.query_batch([OsvQuery("npm", f"p{i}", "1.0.0") for i in range(50)])
    assert 3 <= route.call_count < 50


async def test_retry_wait_beyond_deadline_fails_fast(
    http: httpx.AsyncClient, fake_sleep: FakeSleep, respx_mock: respx.MockRouter
) -> None:
    osv = make_osv(http, fake_sleep, osv_total_timeout=5)
    respx_mock.post(QB).respond(503, headers={"Retry-After": "10"})
    with pytest.raises(UpstreamUnavailableError, match="would pass the 5s overall deadline"):
        await osv.query_batch([OsvQuery("npm", "a", "1.0.0")])
    assert fake_sleep.delays == []


async def test_shared_deadline_across_calls(
    http: httpx.AsyncClient, fake_sleep: FakeSleep, respx_mock: respx.MockRouter
) -> None:
    osv = make_osv(http, fake_sleep, osv_total_timeout=0.1)
    respx_mock.post(QB).respond(json={"results": [{}]})
    respx_mock.get(f"{VULN}GHSA-xvch-5gv4-984h").mock(side_effect=_slow)
    deadline = osv.new_deadline()
    await osv.query_batch([OsvQuery("npm", "a", "1.0.0")], deadline=deadline)
    with pytest.raises(UpstreamUnavailableError, match="overall deadline"):
        await osv.get_vulns(["GHSA-xvch-5gv4-984h"], deadline=deadline)


# ---------------------------------------------------------------- details


async def test_get_vuln_returns_record(osv: OsvClient, respx_mock: respx.MockRouter) -> None:
    record = load_vuln("GHSA-xvch-5gv4-984h")
    respx_mock.get(f"{VULN}GHSA-xvch-5gv4-984h").respond(json=record)
    assert await osv.get_vuln("GHSA-xvch-5gv4-984h") == record


async def test_get_vuln_404_returns_none(osv: OsvClient, respx_mock: respx.MockRouter) -> None:
    route = respx_mock.get(f"{VULN}GHSA-gone").respond(404, json={"code": 5})
    assert await osv.get_vuln("GHSA-gone") is None
    assert route.call_count == 1


async def test_get_vuln_quotes_id(osv: OsvClient, respx_mock: respx.MockRouter) -> None:
    route = respx_mock.get(f"{VULN}a%2Fb").respond(404)
    await osv.get_vuln("a/b")
    assert route.called


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("not json", "not valid JSON"),
        ("[]", "lacks 'id' or 'modified'"),
        ('{"id": "X"}', "lacks 'id' or 'modified'"),
        ('{"modified": "2026-01-01T00:00:00Z"}', "lacks 'id' or 'modified'"),
    ],
)
async def test_get_vuln_bad_record(
    osv: OsvClient, respx_mock: respx.MockRouter, body: str, message: str
) -> None:
    respx_mock.get(f"{VULN}X").respond(200, text=body)
    with pytest.raises(UpstreamUnavailableError, match=message):
        await osv.get_vuln("X")


async def test_get_vuln_retries_5xx(osv: OsvClient, respx_mock: respx.MockRouter) -> None:
    record = load_vuln("PYSEC-2019-217")
    route = respx_mock.get(f"{VULN}PYSEC-2019-217").mock(
        side_effect=[httpx.Response(502), httpx.Response(200, json=record)]
    )
    assert await osv.get_vuln("PYSEC-2019-217") == record
    assert route.call_count == 2


async def test_get_vulns_reports_missing_instead_of_dropping(
    osv: OsvClient, respx_mock: respx.MockRouter
) -> None:
    ids = ["GHSA-29mw-wpgm-hmr9", "GHSA-gone", "GHSA-35jh-r3h4-6jhm"]
    respx_mock.get(f"{VULN}GHSA-29mw-wpgm-hmr9").respond(json=load_vuln("GHSA-29mw-wpgm-hmr9"))
    respx_mock.get(f"{VULN}GHSA-35jh-r3h4-6jhm").respond(json=load_vuln("GHSA-35jh-r3h4-6jhm"))
    respx_mock.get(f"{VULN}GHSA-gone").respond(404)

    details = await osv.get_vulns([*ids, "GHSA-29mw-wpgm-hmr9"])  # duplicate fetched once

    assert list(details.records) == ["GHSA-29mw-wpgm-hmr9", "GHSA-35jh-r3h4-6jhm"]
    assert details.missing == ["GHSA-gone"]
    assert respx_mock.calls.call_count == 3


async def test_get_vulns_empty(osv: OsvClient) -> None:
    details = await osv.get_vulns([])
    assert (details.records, details.missing) == ({}, [])


async def test_get_vulns_failure_surfaces_as_502(
    osv: OsvClient, respx_mock: respx.MockRouter
) -> None:
    respx_mock.get(f"{VULN}A").respond(json=load_vuln("GHSA-29mw-wpgm-hmr9"))
    respx_mock.get(f"{VULN}B").respond(403)
    with pytest.raises(UpstreamUnavailableError, match="OSV vuln B: HTTP 403"):
        await osv.get_vulns(["A", "B"])


async def test_get_vulns_bounded_concurrency(
    http: httpx.AsyncClient, fake_sleep: FakeSleep, respx_mock: respx.MockRouter
) -> None:
    osv = make_osv(http, fake_sleep, osv_detail_concurrency=3)
    in_flight = 0
    peak = 0

    async def respond(request: httpx.Request) -> httpx.Response:
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        await asyncio.sleep(0.01)
        in_flight -= 1
        vuln_id = request.url.path.rsplit("/", 1)[1]
        return httpx.Response(200, json={"id": vuln_id, "modified": "2026-01-01T00:00:00Z"})

    respx_mock.get(url__startswith=VULN).mock(side_effect=respond)
    details = await osv.get_vulns([f"ID-{i}" for i in range(20)])

    assert len(details.records) == 20
    assert peak == 3


# ---------------------------------------------------------------- user agent


async def test_user_agent_sent_on_every_request(
    osv: OsvClient, respx_mock: respx.MockRouter, settings: Settings
) -> None:
    qb = respx_mock.post(QB).respond(json={"results": [{}]})
    vuln = respx_mock.get(f"{VULN}X").respond(404)
    await osv.query_batch([OsvQuery("npm", "a", "1.0.0")])
    await osv.get_vuln("X")
    for route in (qb, vuln):
        assert route.calls.last.request.headers["User-Agent"] == settings.osv_user_agent


def test_default_user_agent_is_descriptive() -> None:
    ua = Settings(_env_file=None).osv_user_agent
    assert ua.startswith("vuln-scanner-api/")
    assert "OSV dependency scanner" in ua
    assert f"httpx/{httpx.__version__}" in ua


def test_user_agent_configurable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OSV_USER_AGENT", "custom/1.0 (ops@example.com)")
    assert Settings(_env_file=None).osv_user_agent == "custom/1.0 (ops@example.com)"
