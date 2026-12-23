"""Unexpected OSV responses (F15a): one we can't read never looks clean.

A batch response fails the call. A single advisory is reported as unreadable, so that the scan keeps
its finding, and the other advisories aren't affected.
"""

import asyncio
import gzip
import json
import zlib
from collections.abc import AsyncIterator, Callable

import httpx
import pytest
import respx

from app.clients.osv import OsvClient, OsvQuery
from app.core.config import Settings
from app.core.errors import UpstreamUnavailableError
from app.core.limits import MAX_ADVISORY_ID_LENGTH
from tests.conftest import OSV_TEST_BASE_URL
from tests.osv_fixtures import load_vuln
from tests.unit.clients.conftest import FakeSleep, make_osv

QB = f"{OSV_TEST_BASE_URL}/v1/querybatch"
VULN = f"{OSV_TEST_BASE_URL}/v1/vulns/"
MODIFIED = "2026-01-01T00:00:00Z"
QUERY = OsvQuery("npm", "a", "1.0.0")
GOOD = "GHSA-xvch-5gv4-984h"


def _ref(vuln_id: str) -> dict[str, str]:
    return {"id": vuln_id, "modified": MODIFIED}


def _record(vuln_id: str = "X", **extra: object) -> dict[str, object]:
    return {"id": vuln_id, "modified": MODIFIED, **extra}


class Stream(httpx.AsyncByteStream):
    """A response body that counts the bytes read from it and whether it was closed."""

    def __init__(self, *chunks: bytes | Exception) -> None:
        self._chunks = chunks
        self.read = 0
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            if isinstance(chunk, Exception):
                raise chunk
            self.read += len(chunk)
            yield chunk

    async def aclose(self) -> None:
        self.closed = True


# ---------------------------------------------------------------- batch items


@pytest.mark.parametrize(
    "item",
    [
        {"error": "internal"},
        {"error": {"code": 13}, "next_page_token": "t"},
        {"code": 3, "message": "bad query"},
        {"vulnerabilities": [_ref("X")]},
        {"vulns": [], "error": "x"},
        {"vulns": [], "error": None},
        {"vulns": [], "error": "x", "next_page_token": "t"},
        {"vulns": None},
        {"vulns": {}},
        {"vulns": "none"},
        {"next_page_token": None},
        {"next_page_token": ""},
        {"next_page_token": 5},
        None,
        [],
        "",
    ],
    ids=str,
)
async def test_batch_item_we_cannot_read_fails(
    osv: OsvClient, respx_mock: respx.MockRouter, item: object
) -> None:
    respx_mock.post(QB).respond(json={"results": [{"vulns": [_ref("A")]}, item]})
    with pytest.raises(UpstreamUnavailableError, match="unexpected response"):
        await osv.query_batch([QUERY, QUERY])


@pytest.mark.parametrize(
    ("item", "ids"),
    [
        ({}, []),
        ({"vulns": []}, []),
        ({"vulns": [], "next_page_token": None}, []),
        ({"vulns": [_ref("A")], "took_ms": 3, "error": None}, ["A"]),
        ({"vulns": [{**_ref("A"), "summary": "s"}]}, ["A"]),
    ],
    ids=str,
)
async def test_batch_item_we_can_read(
    osv: OsvClient, respx_mock: respx.MockRouter, item: object, ids: list[str]
) -> None:
    respx_mock.post(QB).respond(json={"results": [item]})
    [found] = await osv.query_batch([QUERY])
    assert [ref.id for ref in found] == ids


async def test_page_with_only_a_token_continues_with_the_next_page(
    osv: OsvClient, respx_mock: respx.MockRouter
) -> None:
    respx_mock.post(QB).mock(
        side_effect=[
            httpx.Response(200, json={"results": [{"next_page_token": "t"}]}),
            httpx.Response(200, json={"results": [{"vulns": [_ref("A")]}]}),
        ]
    )
    [found] = await osv.query_batch([QUERY])
    assert [ref.id for ref in found] == ["A"]


@pytest.mark.parametrize(
    "encoded_id",
    [
        '""',
        json.dumps("X" * (MAX_ADVISORY_ID_LENGTH + 1)),
        '"GHSA-\\u0000"',
        '"GHSA-\\ud800"',
        "7",
        "null",
    ],
    ids=["empty", "too-long", "nul", "surrogate", "number", "null"],
)
async def test_batch_advisory_id_we_cannot_store_fails(
    osv: OsvClient, respx_mock: respx.MockRouter, encoded_id: str
) -> None:
    body = f'{{"results": [{{"vulns": [{{"id": {encoded_id}, "modified": "{MODIFIED}"}}]}}]}}'
    respx_mock.post(QB).respond(200, content=body.encode())
    with pytest.raises(UpstreamUnavailableError, match="unexpected response"):
        await osv.query_batch([QUERY])


async def test_batch_advisory_id_of_the_longest_length(
    osv: OsvClient, respx_mock: respx.MockRouter
) -> None:
    longest = "X" * MAX_ADVISORY_ID_LENGTH
    respx_mock.post(QB).respond(json={"results": [{"vulns": [_ref(longest)]}]})
    [[ref]] = await osv.query_batch([QUERY])
    assert ref.id == longest


@pytest.mark.parametrize(
    "body",
    [
        b'{"results": [{"vulns": [{"id": "\xff", "modified": "2026-01-01T00:00:00Z"}]}]}',
        b'{"results": [{"vulns": ' + b"[" * 100_000 + b"]" * 100_000 + b"}]}",
        b'{"results": [{}',
        b"",
    ],
    ids=["utf-8", "nesting", "cut-off", "empty"],
)
async def test_batch_body_we_cannot_parse_fails(
    osv: OsvClient, respx_mock: respx.MockRouter, body: bytes
) -> None:
    respx_mock.post(QB).respond(200, content=body)
    with pytest.raises(UpstreamUnavailableError, match="unexpected response"):
        await osv.query_batch([QUERY])


# ---------------------------------------------------------------- advisory details

UNREADABLE = {
    "invalid-json": b"not json",
    "cut-off": json.dumps(_record()).encode()[:-1],
    "empty": b"",
    "invalid-utf-8": b'{"id": "X", "modified": "2026-01-01T00:00:00Z", "summary": "\xff"}',
    "utf-8-surrogate": b'{"id": "X", "modified": "2026-01-01T00:00:00Z", "a": "\xed\xa0\x80"}',
    "nested-too-deep-for-python": b"[" * 200_000 + b"]" * 200_000,
    "nested-too-deep-for-postgresql": json.dumps(_record()).encode()[:-1]
    + b', "a": '
    + b"[" * 8_000
    + b"]" * 8_000
    + b"}",
    "huge-integer": json.dumps(_record()).encode()[:-1] + b', "a": ' + b"9" * 5_000 + b"}",
    "huge-float": json.dumps(_record()).encode()[:-1] + b', "a": 1e999}',
    "nan": json.dumps(_record(a=float("nan"))).encode(),
    "infinity": json.dumps(_record(a=[float("inf")])).encode(),
    "minus-infinity": json.dumps(_record(a={"b": float("-inf")})).encode(),
    "list": b"[]",
    "null": b"null",
    "string": b'"X"',
    "no-id": json.dumps({"modified": MODIFIED}).encode(),
    "no-modified": b'{"id": "X"}',
    "id-is-a-number": json.dumps({"id": 1, "modified": MODIFIED}).encode(),
    "modified-is-null": b'{"id": "X", "modified": null}',
    "other-id": json.dumps(_record("Y")).encode(),
    "nul-in-text": json.dumps(_record(details="a\x00b")).encode(),
    "nul-in-a-key": json.dumps(_record(a={"b\x00": 1})).encode(),
    "surrogate-in-a-list": json.dumps(_record(aliases=["ok", "\ud800"])).encode(),
}


@pytest.mark.parametrize("body", UNREADABLE.values(), ids=UNREADABLE.keys())
async def test_unreadable_advisory_does_not_affect_the_others(
    osv: OsvClient, respx_mock: respx.MockRouter, body: bytes
) -> None:
    good = load_vuln(GOOD)
    respx_mock.get(f"{VULN}{GOOD}").respond(json=good)
    route = respx_mock.get(f"{VULN}X").respond(200, content=body)
    respx_mock.get(f"{VULN}GONE").respond(404)

    details = await osv.get_vulns(["X", GOOD, "GONE"])

    assert details.records == {GOOD: good}
    assert details.unreadable == ["X"]
    assert details.missing == ["GONE"]
    assert route.call_count == 1  # the same answer would come back, so it isn't retried


async def test_escaped_text_that_can_be_stored_is_kept(
    osv: OsvClient, respx_mock: respx.MockRouter
) -> None:
    """A backslash before "u0000" and a surrogate pair look similar, but are fine."""
    record = _record(details="\\u0000 \U0001f600", score=1.5, count=10**100)
    respx_mock.get(f"{VULN}X").respond(200, content=json.dumps(record).encode())
    details = await osv.get_vulns(["X"])
    assert details.records == {"X": record}


@pytest.mark.parametrize("status", [400, 403, 500, 503])
async def test_http_errors_for_an_advisory_still_fail(
    osv: OsvClient, respx_mock: respx.MockRouter, status: int
) -> None:
    respx_mock.get(f"{VULN}X").respond(status, content=b"not json")
    with pytest.raises(UpstreamUnavailableError, match=f"HTTP {status}"):
        await osv.get_vulns(["X"])


async def test_timeouts_for_an_advisory_still_fail(
    osv: OsvClient, respx_mock: respx.MockRouter
) -> None:
    respx_mock.get(f"{VULN}X").mock(side_effect=httpx.ReadTimeout("slow"))
    with pytest.raises(UpstreamUnavailableError, match="ReadTimeout after 4 attempt"):
        await osv.get_vulns(["X"])


# ---------------------------------------------------------------- response size

CAP = 2_000


def _advisory_of(size: int) -> bytes:
    empty = len(json.dumps(_record(details="")))
    return json.dumps(_record(details="x" * (size - empty))).encode()


def _batch_of(size: int) -> bytes:
    empty = len(json.dumps({"results": [{}], "pad": ""}))
    return json.dumps({"results": [{}], "pad": "x" * (size - empty)}).encode()


def _plain(body: bytes) -> httpx.Response:
    return httpx.Response(200, content=body)


def _gzipped(body: bytes) -> httpx.Response:
    return httpx.Response(
        200, stream=Stream(gzip.compress(body)), headers={"Content-Encoding": "gzip"}
    )


def _capped(http: httpx.AsyncClient, fake_sleep: FakeSleep) -> OsvClient:
    return make_osv(http, fake_sleep, osv_max_batch_bytes=CAP, osv_max_advisory_bytes=CAP)


@pytest.mark.parametrize("respond", [_plain, _gzipped], ids=["plain", "gzip"])
async def test_size_limit_is_inclusive(
    http: httpx.AsyncClient,
    fake_sleep: FakeSleep,
    respx_mock: respx.MockRouter,
    respond: Callable[[bytes], httpx.Response],
) -> None:
    osv = _capped(http, fake_sleep)
    respx_mock.get(f"{VULN}X").mock(return_value=respond(_advisory_of(CAP)))
    assert list((await osv.get_vulns(["X"])).records) == ["X"]
    respx_mock.post(QB).mock(return_value=respond(_batch_of(CAP)))
    assert await osv.query_batch([QUERY]) == [[]]


@pytest.mark.parametrize("respond", [_plain, _gzipped], ids=["plain", "gzip"])
async def test_one_byte_over_the_size_limit(
    http: httpx.AsyncClient,
    fake_sleep: FakeSleep,
    respx_mock: respx.MockRouter,
    respond: Callable[[bytes], httpx.Response],
) -> None:
    osv = _capped(http, fake_sleep)
    advisory = respx_mock.get(f"{VULN}X").mock(return_value=respond(_advisory_of(CAP + 1)))
    details = await osv.get_vulns(["X"])
    assert (details.records, details.unreadable) == ({}, ["X"])
    batch = respx_mock.post(QB).mock(return_value=respond(_batch_of(CAP + 1)))
    with pytest.raises(UpstreamUnavailableError, match="over the limit of 2000 bytes"):
        await osv.query_batch([QUERY])
    assert (advisory.call_count, batch.call_count) == (1, 1)


async def test_reading_stops_at_the_limit(
    http: httpx.AsyncClient, fake_sleep: FakeSleep, respx_mock: respx.MockRouter
) -> None:
    osv = _capped(http, fake_sleep)
    stream = Stream(*[b" " * 1_000] * 1_000)
    respx_mock.get(f"{VULN}X").mock(return_value=httpx.Response(200, stream=stream))
    assert (await osv.get_vulns(["X"])).unreadable == ["X"]
    assert stream.read == 3_000
    assert stream.closed


async def test_compressed_bomb_is_never_unpacked(
    http: httpx.AsyncClient,
    fake_sleep: FakeSleep,
    respx_mock: respx.MockRouter,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One chunk of 60 KB holds 60 MB, so checking the size after unpacking a chunk is too late."""
    unpacked: list[int] = []
    original = zlib.decompressobj

    class Counting:
        def __init__(self, wbits: int) -> None:
            self._inner = original(wbits)

        def decompress(self, data: bytes, max_length: int = 0) -> bytes:
            out = self._inner.decompress(data, max_length)
            unpacked.append(len(out))
            return out

        def __getattr__(self, name: str) -> object:
            return getattr(self._inner, name)

    bomb = gzip.compress(b" " * 60_000_000)
    monkeypatch.setattr(zlib, "decompressobj", Counting)
    osv = _capped(http, fake_sleep)
    headers = {"Content-Encoding": "gzip"}
    respx_mock.get(f"{VULN}X").mock(
        side_effect=lambda _: httpx.Response(200, stream=Stream(bomb), headers=headers)
    )
    respx_mock.post(QB).mock(
        side_effect=lambda _: httpx.Response(200, stream=Stream(bomb), headers=headers)
    )
    assert (await osv.get_vulns(["X"])).unreadable == ["X"]
    with pytest.raises(UpstreamUnavailableError, match="over the limit"):
        await osv.query_batch([QUERY])
    assert unpacked == [CAP + 1, CAP + 1]


async def test_compressed_data_that_unpacks_to_nothing_is_limited_too(
    http: httpx.AsyncClient, fake_sleep: FakeSleep, respx_mock: respx.MockRouter
) -> None:
    compressor = zlib.compressobj(wbits=31)
    head = compressor.compress(b"") + compressor.flush(zlib.Z_FULL_FLUSH)
    empty_block = compressor.flush(zlib.Z_FULL_FLUSH) or b"\x00\x00\x00\xff\xff"
    stream = Stream(head, *[empty_block * 200] * 1_000)
    osv = _capped(http, fake_sleep)
    respx_mock.get(f"{VULN}X").mock(
        return_value=httpx.Response(200, stream=stream, headers={"Content-Encoding": "gzip"})
    )
    assert (await osv.get_vulns(["X"])).unreadable == ["X"]
    assert stream.read < 2 * CAP


_GZIPPED = gzip.compress(json.dumps(_record()).encode())


@pytest.mark.parametrize(
    ("encoding", "body"),
    [
        ("gzip", b"not gzip"),
        ("gzip", _GZIPPED[:-10]),
        ("gzip", _GZIPPED + b"more"),
        ("gzip", b""),
        ("br", b"anything"),
        ("gzip, gzip", gzip.compress(_GZIPPED)),
    ],
    ids=["not-gzip", "cut-off", "trailing-data", "empty", "not-requested", "twice"],
)
async def test_compression_we_cannot_read(
    osv: OsvClient, respx_mock: respx.MockRouter, encoding: str, body: bytes
) -> None:
    headers = {"Content-Encoding": encoding}
    respx_mock.route(url__startswith=OSV_TEST_BASE_URL).mock(
        side_effect=lambda _: httpx.Response(200, stream=Stream(body), headers=headers)
    )
    assert (await osv.get_vulns(["X"])).unreadable == ["X"]
    with pytest.raises(UpstreamUnavailableError, match="OSV querybatch"):
        await osv.query_batch([QUERY])


async def test_only_gzip_is_requested(osv: OsvClient, respx_mock: respx.MockRouter) -> None:
    batch = respx_mock.post(QB).respond(json={"results": [{}]})
    advisory = respx_mock.get(f"{VULN}X").respond(json=_record())
    await osv.query_batch([QUERY])
    await osv.get_vulns(["X"])
    for route in (batch, advisory):
        assert route.calls.last.request.headers["Accept-Encoding"] == "gzip"


def test_default_size_limits() -> None:
    settings = Settings(_env_file=None)
    assert settings.osv_max_batch_bytes == 8 * 1024 * 1024
    assert settings.osv_max_advisory_bytes == 2 * 1024 * 1024


# ---------------------------------------------------------------- closing responses


async def test_every_response_is_closed_across_retries(
    osv: OsvClient, respx_mock: respx.MockRouter
) -> None:
    body = json.dumps(_record()).encode()
    streams = [
        Stream(b"busy"),
        Stream(b"slow down"),
        Stream(body[:10], httpx.ReadError("reset")),  # fails while the body is read: retried
        Stream(body),
    ]
    statuses = [503, 429, 200, 200]
    respx_mock.get(f"{VULN}X").mock(
        side_effect=[
            httpx.Response(status, stream=stream)
            for status, stream in zip(statuses, streams, strict=True)
        ]
    )
    assert list((await osv.get_vulns(["X"])).records) == ["X"]
    assert [stream.closed for stream in streams] == [True] * 4


@pytest.mark.parametrize("status", [200, 403, 404, 503])
async def test_response_is_closed_when_it_is_refused(
    osv: OsvClient, respx_mock: respx.MockRouter, status: int
) -> None:
    streams: list[Stream] = []

    def respond(_: httpx.Request) -> httpx.Response:
        streams.append(Stream(b"not json"))
        return httpx.Response(status, stream=streams[-1])

    respx_mock.get(f"{VULN}X").mock(side_effect=respond)
    if status in (403, 503):
        with pytest.raises(UpstreamUnavailableError):
            await osv.get_vulns(["X"])
    else:
        await osv.get_vulns(["X"])
    assert streams
    assert all(stream.closed for stream in streams)


async def test_response_is_closed_when_the_deadline_passes_while_reading(
    http: httpx.AsyncClient, fake_sleep: FakeSleep, respx_mock: respx.MockRouter
) -> None:
    class Slow(Stream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b"{"
            await asyncio.sleep(5)

    osv = make_osv(http, fake_sleep, osv_total_timeout=0.05)
    stream = Slow()
    respx_mock.get(f"{VULN}X").mock(return_value=httpx.Response(200, stream=stream))
    with pytest.raises(UpstreamUnavailableError, match="overall deadline"):
        await osv.get_vulns(["X"])
    assert stream.closed
