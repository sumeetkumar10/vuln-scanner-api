"""Uploaded credentials must not be stored, returned or logged (F18)."""

import hashlib
import json
import logging
import random
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.base import Base
from app.db.models import ScanDependency
from tests.integration.osv_mock import OsvMock
from tests.secrets import (
    SCHEMES,
    SLASHES,
    Secret,
    leaked,
    make_secret,
    random_url,
    urls_with_secret,
)

pytestmark = pytest.mark.integration

type Sessions = async_sessionmaker[AsyncSession]

SCANS = "/api/v1/scans"
REQ, PKG, LOCK = "requirements.txt", "package.json", "package-lock.json"


async def _saved(sessions: Sessions) -> str:
    """Every column of every row of every table."""
    async with sessions() as session:
        rows = [
            f"{table.name}: {dict(row)}"
            for table in Base.metadata.sorted_tables
            for row in (await session.execute(select(table))).mappings()
        ]
    return "\n".join(rows)


async def _check(
    api: httpx.AsyncClient,
    sessions: Sessions,
    caplog: pytest.LogCaptureFixture,
    content: str,
    filename: str,
    secrets: list[Secret],
) -> httpx.Response:
    """Upload, and look for the secrets in every place that text can end up in."""
    raw = content.encode()
    assert all(leaked(secret, content) for secret in secrets)
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        resp = await api.post(SCANS, files={"file": (filename, raw)})
        outputs = {"POST": resp.text, "headers": str(resp.headers)}
        if resp.status_code == 201:
            outputs["GET"] = (await api.get(resp.headers["location"])).text
            assert outputs["GET"] == resp.text
    outputs["rows"] = await _saved(sessions)
    outputs["log"] = caplog.text
    for place, text in outputs.items():
        for secret in secrets:
            assert not leaked(secret, text), (place, content[:300])
    if resp.status_code == 201:  # the hash is still of the original upload
        assert hashlib.sha256(raw).hexdigest() in outputs["rows"]
    return resp


def _pkg(spec: str) -> str:
    return json.dumps({"dependencies": {"a": spec}})


def _lock(entry: dict[str, Any], root: dict[str, Any] | None = None) -> str:
    packages = {"": root or {}, "node_modules/a": entry}
    return json.dumps({"lockfileVersion": 3, "packages": packages})


# name: (file name, content for a URL, expected status)
PLACES: dict[str, tuple[str, Callable[[str], str], int]] = {
    "req-direct": (REQ, lambda u: f"a @ {u}\n", 201),
    "req-egg": (REQ, lambda u: f"{u}#egg=a\n", 201),
    "req-no-egg": (REQ, lambda u: f"{u}\n", 201),
    "req-invalid": (REQ, lambda u: f"a==1 {u}\n", 422),
    "req-upper-case": (REQ, lambda u: f"{u.upper()}\n", 422),
    "req-two-urls": (REQ, lambda u: f"a @ {u} b @ {u}\n", 422),
    "req-continued": (REQ, lambda u: f"a @ {u[:12]}\\\n{u[12:]}\n", 201),
    "include": (REQ, lambda u: f"-r {u}\n", 201),
    "include-attached": (REQ, lambda u: f"-r{u}\n", 201),
    "constraint": (REQ, lambda u: f"-c {u}\n", 201),
    "constraint-long": (REQ, lambda u: f"--constraint={u}\n", 201),
    "two-includes": (REQ, lambda u: f"-r {u} -c {u}\n", 201),
    "editable": (REQ, lambda u: f"-e git+{u}#egg=a\n", 201),
    "editable-no-egg": (REQ, lambda u: f"-e git+{u}\n", 201),
    "editable-after": (REQ, lambda u: f"a==1 -e {u}#egg=b\n", 201),
    "index": (REQ, lambda u: f"-i {u}\n--extra-index-url={u}\n", 201),
    "unknown-option": (REQ, lambda u: f"--nope={u} {u}\n--nope {u}\n", 201),
    "package-json": (PKG, _pkg, 201),
    "package-json-git": (PKG, lambda u: _pkg(f"git+{u}"), 201),
    "package-json-alias": (PKG, lambda u: _pkg(f"npm:{u}"), 201),
    "package-json-range": (PKG, lambda u: _pkg(f"^1 || {u}"), 201),
    "package-json-two": (PKG, lambda u: _pkg(f"x {u} {u}"), 201),
    "package-json-name": (PKG, lambda u: json.dumps({"dependencies": {f"{u}": 1}}), 422),
    "lock-declared": (LOCK, lambda u: _lock({}, {"dependencies": {"b": u}}), 201),
    "lock-resolved": (LOCK, lambda u: _lock({"version": "1.0.0", "resolved": u}), 201),
    "lock-resolved-git": (LOCK, lambda u: _lock({"version": "1.0.0", "resolved": f"git+{u}"}), 201),
    "lock-git-no-slashes": (LOCK, lambda u: _lock({"resolved": f"git+{u.split('//')[1]}"}), 201),
    "lock-version": (LOCK, lambda u: _lock({"version": u}), 201),
    "lock-link": (LOCK, lambda u: _lock({"link": True, "resolved": u}), 201),
    "lock-folder": (
        LOCK,
        lambda u: json.dumps({"lockfileVersion": 3, "packages": {"": {}, u: {}}}),
        201,
    ),
    "lock-path": (
        LOCK,
        lambda u: json.dumps({"lockfileVersion": 3, "packages": {f"{u}/node_modules/": {}}}),
        201,
    ),
    "lock-not-an-object": (
        LOCK,
        lambda u: json.dumps({"lockfileVersion": 3, "packages": {u: 1}}),
        422,
    ),
    "lock-lockfile-version": (LOCK, lambda u: json.dumps({"lockfileVersion": u}), 422),
}
each_place = pytest.mark.parametrize("place", PLACES)


@each_place
async def test_credentials_are_never_shown(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    sessions: Sessions,
    caplog: pytest.LogCaptureFixture,
    place: str,
) -> None:
    filename, content, status = PLACES[place]
    secret = Secret("place")
    resp = await _check(
        api,
        sessions,
        caplog,
        content(f"https://user:{secret.text}@h.example/x"),
        filename,
        [secret],
    )
    assert resp.status_code == status, resp.text


@each_place
async def test_long_credentials_are_redacted_before_the_cut(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    sessions: Sessions,
    caplog: pytest.LogCaptureFixture,
    place: str,
) -> None:
    """The "@" is beyond every limit, so a cut URL would show the start of the password."""
    filename, content, status = PLACES[place]
    secret = Secret("long")
    url = f"https://user:{secret.text}{'x' * 5_000}@h.example/x"
    resp = await _check(api, sessions, caplog, content(url), filename, [secret])
    assert resp.status_code == status, resp.text


@pytest.mark.parametrize("separator", ["@", ":", "/", "#", "?", "%40"])
@pytest.mark.parametrize(
    "place", ["req-direct", "include", "editable", "package-json", "lock-declared"]
)
async def test_special_characters_in_passwords(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    sessions: Sessions,
    caplog: pytest.LogCaptureFixture,
    place: str,
    separator: str,
) -> None:
    filename, content, _ = PLACES[place]
    secret = Secret("special", separator)
    url = f"https://user:{secret.text}@h.example/x"
    await _check(api, sessions, caplog, content(url), filename, [secret])


@pytest.mark.parametrize(
    "template",
    [
        "https://user:{}",
        "https://user:{}@",
        "https://user:{}@[bad/x",
        "https:/user:{}@h.example/x",
        "https:user:{}@h.example/x",
        "https://h.example/x?token={}",
        "https://h.example/x#token={}",
        "//user:{}@h.example/x",
        "user:{}@h.example:org/repo",
    ],
)
async def test_malformed_urls_and_tokens(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    sessions: Sessions,
    caplog: pytest.LogCaptureFixture,
    template: str,
) -> None:
    secret = Secret("malformed")
    url = template.format(secret.text)
    for filename, content in (
        (REQ, f"a @ {url}\n"),
        (REQ, f"-r {url}\n"),
        (PKG, _pkg(url)),
        (LOCK, _lock({}, {"dependencies": {"b": url}})),
    ):
        await _check(api, sessions, caplog, content, filename, [secret])


@pytest.mark.parametrize("prefix", ["", "file:", "npm:"])
async def test_every_scheme_after_a_file_prefix(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    sessions: Sessions,
    caplog: pytest.LogCaptureFixture,
    prefix: str,
) -> None:
    """A link's spec is "file:" and its ``resolved``, whatever that is."""
    secrets, links, declared = [], {}, {}
    for number, (scheme, slashes) in enumerate(
        (scheme, slashes) for scheme in ["", *SCHEMES] for slashes in SLASHES
    ):
        secret = Secret(f"file{number:03}")
        secrets.append(secret)
        url = f"{prefix}{scheme}{':' if scheme else ''}{slashes}user:{secret.text}@host/"
        links[f"node_modules/a{number}"] = {"link": True, "resolved": url}
        declared[f"b{number}"] = f"file:{url}"
    content = json.dumps(
        {"lockfileVersion": 3, "packages": {"": {"dependencies": declared}, **links}}
    )
    resp = await _check(api, sessions, caplog, content, LOCK, secrets)
    assert resp.status_code == 201, resp.text
    assert len(resp.json()["packages"]) == 2 * len(secrets)
    resp = await _check(api, sessions, caplog, json.dumps({"dependencies": declared}), PKG, secrets)
    assert resp.status_code == 201, resp.text


@pytest.mark.parametrize(
    "line",
    [
        "'//{}@host/'",
        '"//{}@host/"',
        "pkg==//{}@host",
        "pkg=='//user:{}@host'",
        "pkg[//{}@host]",
        "pkg (//{}@host)",
        "pkg==1,//{}@host",
        "<//{}@host/x>",
        "'///{}@host/'",
    ],
)
async def test_scheme_less_urls_in_error_details(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    sessions: Sessions,
    caplog: pytest.LogCaptureFixture,
    line: str,
) -> None:
    secret = Secret("detail")
    content = line.format(secret.text) + "\n"
    resp = await _check(api, sessions, caplog, content, REQ, [secret])
    assert resp.status_code == 422
    assert "//***" in resp.json()["detail"]


@pytest.mark.parametrize(
    ("line", "raw_spec"),
    [
        ("org/{0}@github.com/repo#egg=foo", "***@github.com/repo#egg=foo"),
        ("org/{0}@a/{0}@github.com/repo#egg=foo", "***@github.com/repo#egg=foo"),
        (
            "org/{0}@github.com/repo ; python_version > '3'#egg=foo",
            "***@github.com/repo ; python_version > '3'#egg=foo",
        ),
    ],
    ids=["one-at", "two-ats", "marker"],
)
async def test_token_in_a_local_path_with_a_name(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    sessions: Sessions,
    caplog: pytest.LogCaptureFixture,
    line: str,
    raw_spec: str,
) -> None:
    secret = Secret("path")
    resp = await _check(api, sessions, caplog, line.format(secret.text) + "\n", REQ, [secret])
    assert resp.status_code == 201, resp.text
    [package] = resp.json()["packages"]
    assert (package["name"], package["raw_spec"]) == ("foo", raw_spec)
    async with sessions() as session:
        [row] = (await session.execute(select(ScanDependency.name, ScanDependency.raw_spec))).all()
    assert tuple(row) == ("foo", raw_spec)


async def test_random_forms(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    sessions: Sessions,
    caplog: pytest.LogCaptureFixture,
) -> None:
    rng = random.Random(33)  # noqa: S311
    for number in range(150):
        secret = make_secret(rng, number)
        _, text = random_url(secret, rng)
        filename, content, _ = PLACES[rng.choice(["req-no-egg", "package-json", "lock-link"])]
        await _check(api, sessions, caplog, content(text), filename, [secret])


async def test_random_uploads(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    sessions: Sessions,
    caplog: pytest.LogCaptureFixture,
) -> None:
    rng = random.Random(18)  # noqa: S311
    statuses = set()
    for number in range(150):
        secret = make_secret(rng, number)
        filename, content, _ = PLACES[rng.choice(list(PLACES))]
        url = rng.choice([u for u in urls_with_secret(secret, rng) if "//" in u])
        resp = await _check(api, sessions, caplog, content(url), filename, [secret])
        statuses.add(resp.status_code)
    assert statuses == {201, 422}


async def test_redaction_keeps_the_result(api: httpx.AsyncClient, osv_mock: OsvMock) -> None:
    content = (
        b"requests==2.31.0\na @ https://u:s3cret@h.example/a.whl\n"
        b"-e git+https://t0ken@h.example/b.git@v1.0?k=s3cret#egg=b\n-r https://u:s3cret@h.example/r\n"
    )
    resp = await api.post(SCANS, files={"file": (REQ, content)})
    body = resp.json()
    assert osv_mock.queries == [("PyPI", "requests", "2.31.0")]
    assert [
        (p["name"], p["version"], p["pin_status"], p["raw_spec"]) for p in body["packages"]
    ] == [
        ("requests", "2.31.0", "pinned", "requests==2.31.0"),
        ("a", None, "unverifiable", "a @ https://***@h.example/a.whl"),
        ("b", None, "unverifiable", "-e git+https://***@h.example/b.git@v1.0?***#egg=b"),
    ]
    assert body["warnings"] == [
        "line 4: skipped include 'https://***@h.example/r' (only the uploaded file is scanned)"
    ]


@pytest.mark.parametrize("filename", [REQ, PKG, LOCK])
async def test_full_size_upload_is_fast(
    api: httpx.AsyncClient, osv_mock: OsvMock, filename: str
) -> None:
    size = 2_000_000
    url = "https://user:s3cret@h.example/x?t=s3cret"
    if filename == REQ:
        content = "".join(f"p{i} @ {url}{'x' * 340}\n" for i in range(4_900))
    elif filename == PKG:
        content = _pkg("https://user:" + "a@b:c/?#" * (size // 8) + "@h.example/x")
    else:
        spec = url + "x" * 330
        content = _lock({}, {"dependencies": {f"p{i}": spec for i in range(4_900)}})
    assert size * 0.9 < len(content) <= 2 * 1024 * 1024
    start = time.process_time()
    resp = await api.post(SCANS, files={"file": (filename, content.encode())})
    assert time.process_time() - start < 20
    assert resp.status_code == 201, resp.text[:300]
    assert "s3cret" not in resp.text


# ------------------------------------------------------------------ Location


async def test_trailing_slash_does_not_redirect_to_the_host(api: httpx.AsyncClient) -> None:
    resp = await api.post(f"{SCANS}/", headers={"Host": "evil.example"})
    assert resp.status_code == 404
    assert resp.headers["content-type"] == "application/problem+json"
    assert "location" not in resp.headers


@pytest.mark.parametrize("root_path", ["", "/scanner"])
async def test_location_is_relative_and_ignores_the_host(
    api_app: FastAPI, osv_mock: OsvMock, root_path: str
) -> None:
    async with api_app.router.lifespan_context(api_app):
        transport = httpx.ASGITransport(app=api_app, root_path=root_path)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as api:
            resp = await api.post(
                root_path + SCANS,
                files={"file": (REQ, b"six\n")},
                headers={"Host": "evil.example", "X-Forwarded-Host": "evil.example"},
            )
            assert resp.status_code == 201, resp.text
            location = resp.headers["location"]
            assert location == f"{root_path}{SCANS}/{resp.json()['id']}"
            assert (await api.get(location)).json() == resp.json()
