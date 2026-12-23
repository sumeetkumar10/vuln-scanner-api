"""Uploads don't stay in temporary storage or memory while a scan waits on OSV (F11)."""

import asyncio
import errno
import logging
import sys
import tempfile
from collections.abc import AsyncIterator
from typing import IO, Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.datastructures import UploadFile

from app.api.deps import get_app_settings
from app.core.config import Settings
from app.core.errors import ManifestParseError
from app.db.models import Scan
from app.parsers.base import ParsedManifest
from app.parsers.registry import ParserRegistry
from tests.integration.osv_mock import OsvMock

pytestmark = pytest.mark.integration

SCANS = "/api/v1/scans"
PROBLEM = "application/problem+json"
SPOOLED = 1536 * 1024  # over 1 MiB, so it is written to disk
SMALL = ("requirements.txt", b"a==1\n")
# A comment, so that it parses to one dependency however large it is.
LARGE = ("requirements.txt", b"a==1\n" + (b"#" + b"x" * 98 + b"\n") * (SPOOLED // 100))
EXTRA = ("private-name.bin", b"private-content" * (SPOOLED // 15))

type Files = list[tuple[str, tuple[str, bytes]]]
type Spools = list[tempfile.SpooledTemporaryFile[bytes]]


@pytest.fixture
def spools(monkeypatch: pytest.MonkeyPatch) -> Spools:
    """Every file that the multipart parser creates."""
    created: Spools = []

    class Recorded(tempfile.SpooledTemporaryFile[bytes]):
        def __init__(self, max_size: int = 0) -> None:
            super().__init__(max_size=max_size)
            created.append(self)

    monkeypatch.setattr("starlette.formparsers.SpooledTemporaryFile", Recorded)
    return created


async def _post(api: httpx.AsyncClient, files: Files) -> httpx.Response:
    return await api.post(SCANS, files=files)


async def _scan_count(sessions: async_sessionmaker[AsyncSession]) -> int:
    async with sessions() as session:
        return (await session.execute(select(func.count()).select_from(Scan))).scalar_one()


def _open(spools: Spools) -> list[int]:
    return [i for i, spool in enumerate(spools) if not spool.closed]


# ------------------------------------------------------------------ released early


@pytest.mark.parametrize(
    "files",
    [
        [("file", LARGE)],
        [("file", SMALL), ("other", EXTRA)],
        [("other", EXTRA), ("file", SMALL)],
        [("file", EXTRA), ("file", SMALL)],
        [("file", SMALL), ("format", EXTRA)],
    ],
    ids=["one", "extra-after", "extra-before", "second-file", "file-as-format"],
)
async def test_every_file_is_closed_before_parsing_and_before_osv(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    spools: Spools,
    files: Files,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[tuple[str, list[int]]] = []
    real_parse = ParserRegistry.parse

    def parse(self: ParserRegistry, content: bytes, **kwargs: Any) -> ParsedManifest:
        seen.append(("parse", _open(spools)))
        return real_parse(self, content, **kwargs)

    async def before_osv(_: httpx.Request) -> None:
        seen.append(("osv", _open(spools)))

    monkeypatch.setattr(ParserRegistry, "parse", parse)
    osv_mock.before_querybatch = before_osv
    resp = await _post(api, files)
    if ("format", EXTRA) in files:  # not text: refused before the route runs
        assert (resp.status_code, seen) == (422, [])
    else:
        assert resp.status_code == 201, resp.text
        assert seen == [("parse", []), ("osv", [])]
    assert len(spools) == len(files)
    assert _open(spools) == []


async def test_upload_bytes_are_not_kept_in_memory_during_the_osv_wait(
    api: httpx.AsyncClient, osv_mock: OsvMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    contents: list[bytes] = []
    references: list[int] = []
    real_read = UploadFile.read

    async def read(self: UploadFile, size: int = -1) -> bytes:
        contents.append(await real_read(self, size))
        return contents[0]

    async def before_osv(_: httpx.Request) -> None:
        references.append(sys.getrefcount(contents[0]))

    monkeypatch.setattr(UploadFile, "read", read)
    osv_mock.before_querybatch = before_osv
    assert (await _post(api, [("file", LARGE)])).status_code == 201
    assert len(contents[0]) == len(LARGE[1])
    assert references == [2]  # the list above and getrefcount's own argument


# ------------------------------------------------------------------ early exits


@pytest.fixture
def small_limit(api_app: FastAPI, settings: Settings) -> None:
    limited = settings.model_copy(update={"max_upload_bytes": 1024 * 1024})
    api_app.dependency_overrides[get_app_settings] = lambda: limited


@pytest.mark.usefixtures("small_limit")
async def test_file_over_the_size_limit(api: httpx.AsyncClient, spools: Spools) -> None:
    resp = await _post(api, [("file", LARGE), ("other", SMALL)])
    assert resp.status_code == 413
    assert (len(spools), _open(spools)) == (2, [])


@pytest.mark.parametrize(
    ("files", "status"),
    [
        ([("other", EXTRA)], 422),
        ([("file", ("requirements.txt", b"\xff\xfeA")), ("other", EXTRA)], 422),
        ([("file", ("x" * 256, b"a==1\n")), ("other", EXTRA)], 422),
        ([("file", ("notes.xyz", b"hello")), ("other", EXTRA)], 415),
    ],
    ids=["no-file", "bad-manifest", "bad-file-name", "unknown-format"],
)
async def test_refused_upload(
    api: httpx.AsyncClient, spools: Spools, files: Files, status: int
) -> None:
    resp = await _post(api, files)
    assert resp.status_code == status, resp.text
    assert (len(spools), _open(spools)) == (len(files), [])


async def test_files_are_closed_when_a_bad_manifest_is_refused(
    api: httpx.AsyncClient, spools: Spools, monkeypatch: pytest.MonkeyPatch
) -> None:
    still_open: list[list[int]] = []

    def refuse(*_: object, **__: object) -> None:
        still_open.append(_open(spools))
        raise ManifestParseError("refused")

    monkeypatch.setattr(ParserRegistry, "parse", refuse)
    assert (await _post(api, [("file", LARGE), ("other", SMALL)])).status_code == 422
    assert still_open == [[]]


async def _cancel_when(started: asyncio.Event, request: asyncio.Task[httpx.Response]) -> None:
    async with asyncio.timeout(10):
        await started.wait()
    request.cancel()
    with pytest.raises(asyncio.CancelledError):
        await request


@pytest.mark.parametrize("stage", ["receiving", "reading", "osv"])
async def test_cancelled_request(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    spools: Spools,
    monkeypatch: pytest.MonkeyPatch,
    stage: str,
) -> None:
    started = asyncio.Event()
    open_when_cancelled: list[int] = []

    async def hang(*_: object) -> bytes:
        open_when_cancelled.extend(_open(spools))
        started.set()
        await asyncio.sleep(3600)
        return b""

    async def partial_body() -> AsyncIterator[bytes]:
        yield (
            b"--b\r\nContent-Disposition: form-data; "
            b'name="file"; filename="requirements.txt"\r\n\r\n'
        ) + LARGE[1]
        yield await hang()

    async def hanging_osv(_: httpx.Request) -> None:
        await hang()

    files: Files = [("file", LARGE), ("other", SMALL)]
    if stage == "receiving":
        headers = {"content-type": "multipart/form-data; boundary=b"}
        request = asyncio.create_task(api.post(SCANS, content=partial_body(), headers=headers))
    else:
        if stage == "reading":
            monkeypatch.setattr(UploadFile, "read", hang)
        osv_mock.before_querybatch = hanging_osv
        request = asyncio.create_task(_post(api, files))
    await _cancel_when(started, request)
    assert open_when_cancelled == {"receiving": [0], "reading": [0, 1], "osv": []}[stage]
    assert spools
    assert _open(spools) == []


# ------------------------------------------------------------------ storage full


def _fail_with(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    def refuse(**_: object) -> IO[bytes]:
        raise OSError(code, "refused")

    monkeypatch.setattr(tempfile, "TemporaryFile", refuse)


async def _assert_storage_full(
    resp: httpx.Response, sessions: async_sessionmaker[AsyncSession], log: str
) -> None:
    assert resp.status_code == 503, resp.text
    assert resp.headers["content-type"] == PROBLEM
    assert int(resp.headers["retry-after"]) > 0
    assert "connection" not in resp.headers  # closing could reset a client that is still sending
    assert resp.json()["title"] == "Temporary storage full"
    assert "scan_id" not in resp.json()
    assert await _scan_count(sessions) == 0
    assert "WARNING" in log
    assert "temporary storage is full" in log
    for private in ("private-name", "private-content", "requirements.txt", "Traceback"):
        assert private not in log


async def test_full_storage_is_503_and_the_api_recovers(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    sessions: async_sessionmaker[AsyncSession],
    spools: Spools,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Real ENOSPC: every write to /dev/full fails, also the one that closing a file retries."""
    with pytest.MonkeyPatch.context() as patch, caplog.at_level(logging.INFO, "app"):
        patch.setattr(tempfile, "TemporaryFile", lambda **_: open("/dev/full", "r+b"))  # noqa: SIM115
        resp = await _post(api, [("file", SMALL), ("other", EXTRA)])
    await _assert_storage_full(resp, sessions, caplog.text)
    assert (len(spools), _open(spools)) == (2, [])
    assert not osv_mock.querybatch.called

    assert (await api.get("/healthz")).status_code == 200
    assert (await _post(api, [("file", LARGE)])).status_code == 201


@pytest.mark.parametrize("code", [errno.ENOSPC, errno.EDQUOT], ids=["ENOSPC", "EDQUOT"])
async def test_each_no_space_error_is_503(
    api: httpx.AsyncClient,
    sessions: async_sessionmaker[AsyncSession],
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    code: int,
) -> None:
    _fail_with(monkeypatch, code)
    with caplog.at_level(logging.INFO, "app"):
        resp = await _post(
            api, [("file", LARGE), ("other", ("private-name.bin", b"private-content"))]
        )
    await _assert_storage_full(resp, sessions, caplog.text)


async def test_other_storage_errors_stay_400(
    api: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fail_with(monkeypatch, errno.EIO)
    resp = await _post(api, [("file", LARGE)])
    assert (resp.status_code, resp.headers["content-type"]) == (400, PROBLEM)
    assert "retry-after" not in resp.headers


@pytest.mark.parametrize(
    ("content_type", "body"),
    [
        ("multipart/form-data", b"x"),
        ("multipart/form-data; boundary=b", b"not multipart"),
        ("multipart/form-data; boundary=b", b"--b\r\nContent-Disposition: form-data\r\n\r\nx"),
    ],
    ids=["no-boundary", "garbage", "no-name"],
)
async def test_malformed_multipart_stays_400(
    api: httpx.AsyncClient, content_type: str, body: bytes
) -> None:
    resp = await api.post(SCANS, content=body, headers={"content-type": content_type})
    assert (resp.status_code, resp.headers["content-type"]) == (400, PROBLEM)
