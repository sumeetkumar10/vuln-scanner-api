"""Hostile uploads end to end against PostgreSQL: 422 problem+json and nothing saved (F7)."""

import json
import random
import string

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.clients.osv import OsvClient
from app.core.config import Settings
from app.core.errors import InvalidUploadError
from app.db.models import Scan
from app.parsers.base import MAX_NAME_LENGTH, MAX_VERSION_LENGTH
from app.repositories.scan_repository import ScanRepository
from app.services.osv_service import OsvService
from app.services.scan_service import MAX_FILENAME_LENGTH, ScanService
from tests.integration.factories import make_pinned, make_scan
from tests.integration.osv_mock import OsvMock

pytestmark = pytest.mark.integration

SCANS = "/api/v1/scans"
_random = random.Random(7)  # noqa: S311  # test data, not security

# Random text, because PostgreSQL compresses repeated characters and would hide the index limit.
_ALNUM = string.ascii_lowercase + string.digits


def _ascii(length: int) -> str:
    return "".join(_random.choices(_ALNUM, k=length))


def _four_byte(length: int) -> str:
    return "".join(chr(_random.randrange(0x20000, 0x2A6D0)) for _ in range(length))


def _semver(length: int) -> str:
    return "1.0.0-a" + _ascii(length - 7)


def _lock(packages: dict[str, object]) -> bytes:
    return json.dumps({"lockfileVersion": 3, "packages": packages}).encode()


def _package(dependencies: dict[str, object]) -> bytes:
    return json.dumps({"dependencies": dependencies}).encode()


async def _scan_count(sessions: async_sessionmaker[AsyncSession]) -> int:
    async with sessions() as session:
        return (await session.execute(select(func.count()).select_from(Scan))).scalar_one()


DEEP_LIST = b"[" * 200_000
DEEP_OBJECT = b'{"a":' * 200_000 + b"1" + b"}" * 200_000
HUGE_INT = b'{"a": ' + b"1" * 5_000 + b"}"
STORED = "NUL character or a lone surrogate"
NAME = "package name is longer than 300 characters"
VERSION = "version is longer than 255 characters"

# (id, file name, content, expected part of the detail)
type Case = tuple[str, str, bytes, str]

CASES: list[Case] = [
    *(
        (f"{kind}-{filename}", filename, content, message)
        for filename in ("package.json", "package-lock.json", "unknown.json")  # the last: sniffed
        for kind, content, message in (
            ("deep-list", DEEP_LIST, "nested too deeply"),
            ("deep-object", DEEP_OBJECT, "nested too deeply"),
            ("huge-int", HUGE_INT, "number that is too long"),
        )
    ),
    *(
        (f"{kind}-{where}", filename, content, STORED)
        for kind, bad in (("nul", "a\x00b"), ("surrogate", "a\ud800b"))
        for where, filename, content in (
            ("package-name", "package.json", _package({bad: "1.0.0"})),
            ("package-spec", "package.json", _package({"a": f"^{bad}"})),
            (
                "lock-path",
                "package-lock.json",
                _lock({f"node_modules/{bad}": {"version": "1.0.0"}}),
            ),
            (
                "lock-name",
                "package-lock.json",
                _lock({"node_modules/a": {"name": bad, "version": "1.0.0"}}),
            ),
            ("lock-version", "package-lock.json", _lock({"node_modules/a": {"version": bad}})),
            ("lock-declared", "package-lock.json", _lock({"": {"dependencies": {"a": bad}}})),
            (
                "lock-link",
                "package-lock.json",
                _lock({"node_modules/a": {"resolved": bad, "link": True}}),
            ),
            ("lock-warning", "package-lock.json", _lock({bad: {"version": "1.0.0"}})),
        )
    ),
    ("nul-req-version", "requirements.txt", b"a===1\x002\n", STORED),
    (
        "nul-req-marker",
        "requirements.txt",
        b'a==1; python_version > "\x00"\n',
        "invalid requirement",
    ),
    ("nul-req-url", "requirements.txt", b"a @ https://x.example/\x00\n", STORED),
    ("nul-req-warning", "requirements.txt", b"a==1\n-r x\x00y.txt\n", STORED),
    ("nul-req-name", "requirements.txt", b"a\x00b==1\n", "invalid requirement"),
    (
        "surrogate-req-utf16",
        "requirements.txt",
        b"\xff\xfe" + "a==1 # \ud800".encode("utf-16-le", "surrogatepass"),
        "not valid UTF-16",
    ),
    ("name-package", "package.json", _package({_ascii(301): "1.0.0"}), NAME),
    ("name-package-range", "package.json", _package({_four_byte(301): "^1.0.0"}), NAME),
    ("name-lock", "package-lock.json", _lock({"node_modules/" + _ascii(6_000): {}}), NAME),
    ("name-req", "requirements.txt", f"{_ascii(301)}==1\n".encode(), NAME),
    (
        "name-req-egg",
        "requirements.txt",
        f"-e git+https://x.example/a#egg={_ascii(6_000)}\n".encode(),
        NAME,
    ),
    ("version-package", "package.json", _package({"a": _semver(256)}), VERSION),
    ("version-package-v", "package.json", _package({"a": f"=v{_semver(6_000)}"}), VERSION),
    (
        "version-lock",
        "package-lock.json",
        _lock({"node_modules/a": {"version": _semver(6_000)}}),
        VERSION,
    ),
    ("version-req", "requirements.txt", f"a==1.0+a{_ascii(251)}\n".encode(), VERSION),
    ("version-req-digits", "requirements.txt", b"a==" + b"1" * 5_000 + b"\n", VERSION),
    ("version-req-any", "requirements.txt", f"a==={_four_byte(256)}\n".encode(), VERSION),
    (
        "deep-marker",
        "requirements.txt",
        b"a==1; " + b"(" * 100_000 + b'python_version > "3"' + b")" * 100_000,
        "invalid requirement",
    ),
    # The detail itself contains the surrogate.
    (
        "surrogate-in-detail",
        "package.json",
        b'{"dependencies": {"a\\ud800": 1}}',
        "a\\ud800: version spec must be a string",
    ),
]


@pytest.mark.parametrize(
    ("filename", "content", "message"), [c[1:] for c in CASES], ids=[c[0] for c in CASES]
)
async def test_hostile_manifest_is_422_and_not_saved(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    sessions: async_sessionmaker[AsyncSession],
    filename: str,
    content: bytes,
    message: str,
) -> None:
    resp = await api.post(SCANS, files={"file": (filename, content)})
    assert resp.status_code == 422, resp.text[:500]
    assert resp.headers["content-type"] == "application/problem+json"
    detail = resp.json()["detail"]
    assert message in detail
    assert len(detail) <= 1_100
    assert await _scan_count(sessions) == 0
    assert not osv_mock.querybatch.called
    assert (await api.get("/healthz")).status_code == 200


# ------------------------------------------------------------------ exactly at the limits

NPM_NAME, NPM_VERSION = _four_byte(MAX_NAME_LENGTH), _semver(MAX_VERSION_LENGTH)
# "===" takes any text as a version, so it can have 4-byte characters; PyPI names are ASCII.
PYPI_NAME, PYPI_VERSION = _ascii(MAX_NAME_LENGTH), _four_byte(MAX_VERSION_LENGTH)


@pytest.mark.parametrize(
    ("filename", "content", "name", "version"),
    [
        ("package.json", _package({NPM_NAME: NPM_VERSION}), NPM_NAME, NPM_VERSION),
        (
            "package-lock.json",
            _lock({f"node_modules/{NPM_NAME}": {"version": NPM_VERSION}}),
            NPM_NAME,
            NPM_VERSION,
        ),
        (
            "requirements.txt",
            f"{PYPI_NAME}==={PYPI_VERSION}\n".encode(),
            PYPI_NAME,
            PYPI_VERSION,
        ),
    ],
    ids=["package.json", "package-lock.json", "requirements.txt"],
)
async def test_name_and_version_at_the_limits_are_saved_unchanged(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    filename: str,
    content: bytes,
    name: str,
    version: str,
) -> None:
    resp = await api.post(SCANS, files={"file": (filename, content)})
    assert resp.status_code == 201, resp.text[:500]
    [package] = resp.json()["packages"]
    assert (package["name"], package["version"]) == (name, version)
    assert [q[1:] for q in osv_mock.queries] == [(name, version)]
    got = await api.get(f"{SCANS}/{resp.json()['id']}")
    assert got.json() == resp.json()


async def test_index_accepts_the_longest_name_with_the_longest_version(
    session: AsyncSession,
) -> None:
    """Worst case, 4 bytes per character in both; no single format can reach it today."""
    name, version = _four_byte(MAX_NAME_LENGTH), _four_byte(MAX_VERSION_LENGTH)
    dep = make_pinned(name, version, normalized_name=name)
    saved = await ScanRepository(session).add(make_scan(dependencies=[dep]))
    assert [(d.normalized_name, d.version) for d in saved.dependencies] == [(name, version)]


async def test_index_limit_is_real(session: AsyncSession) -> None:
    """Shows that the random text above isn't compressed: a bit longer and PostgreSQL refuses."""
    name = _four_byte(700)
    with pytest.raises(DBAPIError, match="exceeds btree version 4 maximum 2704"):
        await ScanRepository(session).add(make_scan(dependencies=[make_pinned(name, "1")]))


async def test_long_range_is_still_reported_as_unverifiable(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    """Only names and versions are limited; a long range is stored in full."""
    spec = ">=" + "1" * 5_000
    resp = await api.post(SCANS, files={"file": ("requirements.txt", f"a{spec}\n".encode())})
    assert resp.status_code == 201, resp.text[:500]
    [package] = resp.json()["packages"]
    assert (package["pin_status"], package["raw_spec"]) == ("unverifiable", f"a{spec}")


# ------------------------------------------------------------------ upload file name


async def _post_raw_filename(api: httpx.AsyncClient, filename: bytes) -> httpx.Response:
    """httpx escapes control characters in file names, so build the body by hand."""
    body = (
        b'--b\r\nContent-Disposition: form-data; name="format"\r\n\r\nrequirements.txt\r\n'
        b'--b\r\nContent-Disposition: form-data; name="file"; filename="' + filename + b'"\r\n\r\n'
        b"a==1\n\r\n--b--\r\n"
    )
    return await api.post(
        SCANS, content=body, headers={"content-type": "multipart/form-data; boundary=b"}
    )


@pytest.mark.parametrize(
    ("filename", "message"),
    [
        (b"req\x00.txt", "file name contains a NUL character or a lone surrogate"),
        (b"a" * 256, "file name is longer than 255 characters"),
        (b"a" * 3_000, "file name is longer than 255 characters"),
    ],
    ids=["nul", "256", "3000"],
)
async def test_bad_upload_filename_is_422_and_not_saved(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    sessions: async_sessionmaker[AsyncSession],
    filename: bytes,
    message: str,
) -> None:
    resp = await _post_raw_filename(api, filename)
    assert resp.status_code == 422, resp.text[:500]
    assert resp.headers["content-type"] == "application/problem+json"
    assert resp.json()["title"] == "Invalid upload"
    assert message in resp.json()["detail"]
    assert await _scan_count(sessions) == 0
    assert not osv_mock.querybatch.called
    assert (await api.get("/healthz")).status_code == 200


async def test_huge_upload_filename_is_refused_by_the_multipart_parser(
    api: httpx.AsyncClient, sessions: async_sessionmaker[AsyncSession]
) -> None:
    """The header is over the parser's own limit, so this stays a 400 like other bad multipart."""
    resp = await _post_raw_filename(api, b"a" * 60_000)
    assert resp.status_code == 400
    assert resp.headers["content-type"] == "application/problem+json"
    assert await _scan_count(sessions) == 0


async def test_encoded_surrogate_in_the_filename_is_stored_as_latin1(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    """Starlette decodes a name that isn't UTF-8 as Latin-1, so no surrogate reaches us."""
    resp = await _post_raw_filename(api, b"\xed\xa0\x80.txt")
    assert resp.status_code == 201, resp.text[:500]
    assert resp.json()["filename"] == "\xed\xa0\x80.txt"


@pytest.mark.parametrize("filename", ["req\ud800.txt", "req\x00.txt", "a" * 256])
async def test_service_rejects_bad_filenames_itself(
    api_app: FastAPI,
    api: httpx.AsyncClient,
    sessions: async_sessionmaker[AsyncSession],
    settings: Settings,
    filename: str,
) -> None:
    osv = OsvService(OsvClient(api_app.state.http_client, settings), sessions)
    with pytest.raises(InvalidUploadError):
        await ScanService(sessions, osv, settings).create_scan(
            b"a==1", filename=filename, format_name="requirements.txt"
        )
    assert await _scan_count(sessions) == 0


async def test_filename_at_the_limit_is_saved_and_folders_do_not_count(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    filename = _four_byte(MAX_FILENAME_LENGTH)
    resp = await _post_raw_filename(api, b"folder/" * 100 + filename.encode())
    assert resp.status_code == 201, resp.text[:500]
    assert resp.json()["filename"] == filename


# ------------------------------------------------------------------ other echoes and errors


@pytest.mark.parametrize("format_name", ["x\ud800", "x" * 60_000, "x\x00"])
async def test_unknown_format_is_a_short_415(api: httpx.AsyncClient, format_name: str) -> None:
    form = {"format": format_name.encode("utf-8", "surrogatepass")}
    resp = await api.post(SCANS, files={"file": ("a", b"a==1")}, data=form)
    assert resp.status_code == 415
    assert resp.headers["content-type"] == "application/problem+json"
    assert "supported: package-lock.json" in resp.json()["detail"]
    assert len(resp.text) < 1_200


async def test_database_failure_before_the_scan_is_saved_is_a_generic_500(
    api_app: FastAPI, api: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fail(*_: object) -> None:
        raise RuntimeError("secret internals")

    monkeypatch.setattr(ScanRepository, "add", fail)
    transport = httpx.ASGITransport(app=api_app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        resp = await client.post(SCANS, files={"file": ("requirements.txt", b"a==1")})
        assert (await client.get("/healthz")).status_code == 200
    assert resp.status_code == 500
    assert resp.headers["content-type"] == "application/problem+json"
    assert resp.json()["detail"] == "unexpected internal error"
    assert "secret" not in resp.text
