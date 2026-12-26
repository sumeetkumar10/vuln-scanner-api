"""End-to-end: POST/GET /api/v1/scans against Postgres, with OSV faked from frozen fixtures."""

import asyncio
import json
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from fastapi import FastAPI
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.deps import get_scan_service, get_sessionmaker
from app.core.config import Settings
from app.core.types import JsonObject
from app.db.models import OsvVulnerability, Scan
from app.main import create_app
from app.parsers.base import PinStatus
from app.parsers.registry import default_registry
from tests.integration.osv_mock import OsvMock
from tests.osv_fixtures import load_vuln

pytestmark = pytest.mark.integration

MANIFESTS = Path(__file__).resolve().parents[1] / "fixtures" / "manifests"
SCANS = "/api/v1/scans"
REQUESTS_FINDINGS = ["GHSA-9hjg-9r4m-mvj7", "GHSA-9wx4-h78v-vm56", "GHSA-gc5v-m9x4-r6x2"]
PROBLEM = "application/problem+json"

# Any: JSON response bodies are open dicts; tests index into them directly.
type Body = dict[str, Any]


async def _post(
    api: httpx.AsyncClient, content: bytes, filename: str = "requirements.txt", **form: str
) -> httpx.Response:
    return await api.post(SCANS, files={"file": (filename, content)}, data=form)


async def _post_manifest(api: httpx.AsyncClient, name: str) -> httpx.Response:
    return await _post(api, (MANIFESTS / name).read_bytes(), name)


def _package(body: Body, name: str) -> Body:
    matches = [p for p in body["packages"] if p["name"] == name]
    assert len(matches) == 1, f"{name}: {matches}"
    package: Body = matches[0]
    return package


async def _scan_count(sessions: async_sessionmaker[AsyncSession]) -> int:
    async with sessions() as session:
        return (await session.execute(select(func.count()).select_from(Scan))).scalar_one()


def _record(vuln_id: str, aliases: list[str], events: list[dict[str, str]]) -> JsonObject:
    """Minimal OSV-shaped record for package ``pkg`` (inline test data)."""
    return {
        "id": vuln_id,
        "modified": "2026-01-01T00:00:00Z",
        "aliases": aliases,
        "summary": f"issue {vuln_id}",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "pkg"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, *events]}],
            }
        ],
    }


# ------------------------------------------------------------------ happy path


async def test_requirements_txt_end_to_end(api: httpx.AsyncClient, osv_mock: OsvMock) -> None:
    content = (MANIFESTS / "requirements.txt").read_bytes()
    manifest = default_registry.parse(content, filename="requirements.txt")
    pinned = [d for d in manifest.dependencies if d.pin_status is PinStatus.PINNED]

    resp = await _post(api, content)

    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert resp.headers["location"] == f"{SCANS}/{body['id']}"
    assert body["status"] == "completed"
    assert body["error"] is None
    assert body["format"] == "requirements.txt"
    assert body["ecosystem"] == "PyPI"
    assert body["completed_at"] is not None
    assert body["warnings"] == manifest.warnings  # parser warnings (-r / -c includes)
    assert body["summary"] == {
        "total_packages": len(manifest.dependencies),
        "vulnerable_packages": 1,
        "unverifiable_packages": len(manifest.dependencies) - len(pinned),
        "findings_by_severity": {
            "critical": 0,
            "high": 0,
            "medium": 3,
            "low": 0,
            "none": 0,
            "unknown": 0,
        },
    }

    # Only pinned dependencies reach OSV, by normalized name; ranges never do.
    assert sorted(osv_mock.queries) == sorted(
        ("PyPI", d.normalized_name, d.version or "") for d in pinned
    )
    for package in body["packages"]:
        if package["pin_status"] == "unverifiable":
            assert package["version"] is None
            assert package["unverifiable_reason"]
            assert package["findings"] == []

    requests = _package(body, "requests")
    assert [f["id"] for f in requests["findings"]] == REQUESTS_FINDINGS
    first = requests["findings"][0]
    assert first == {
        "id": "GHSA-9hjg-9r4m-mvj7",
        "aliases": ["CVE-2024-47081", "PYSEC-2026-1872"],
        "summary": first["summary"],
        "severity": "medium",
        "severity_source": "cvss",
        "cvss_score": 5.3,
        "cvss_vector": first["cvss_vector"],
        "cvss_version": first["cvss_version"],
        "fixed_versions": ["2.32.4"],
        "last_affected": [],
        "recommended_fix": "2.32.4",
        "fix_available": True,
        "major_upgrade": False,  # 2.31.0 → 2.32.4
        "url": "https://osv.dev/vulnerability/GHSA-9hjg-9r4m-mvj7",
    }
    # Package level: the highest of 2.32.4 / 2.32.0 / 2.33.0, all confirmed fixes.
    assert [f["recommended_fix"] for f in requests["findings"]] == ["2.32.4", "2.32.0", "2.33.0"]
    assert requests["recommended_version"] == "2.33.0"
    assert requests["major_upgrade"] is False
    assert requests["unresolved_findings"] == 0
    flask_login = _package(body, "Flask_Login")
    assert flask_login["findings"] == []
    assert (flask_login["recommended_version"], flask_login["unresolved_findings"]) == (None, 0)


async def test_get_returns_the_same_report_as_post(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    posted = await _post_manifest(api, "requirements.txt")
    got = await api.get(f"{SCANS}/{posted.json()['id']}")
    assert got.status_code == 200
    assert got.content == posted.content


async def test_package_lock_end_to_end(api: httpx.AsyncClient, osv_mock: OsvMock) -> None:
    resp = await _post_manifest(api, "package-lock.json")
    assert resp.status_code == 201, resp.text
    body = resp.json()
    lodash = [p for p in body["packages"] if p["name"] == "lodash" and p["version"] == "4.17.20"]
    assert {f["id"] for f in lodash[0]["findings"]} == {
        "GHSA-29mw-wpgm-hmr9",
        "GHSA-35jh-r3h4-6jhm",
        "GHSA-r5fr-rjxr-66jc",
        "GHSA-xxjr-mmjv-4gpg",
    }
    # The aliased install ("old-lodash" → name: lodash) is queried as lodash.
    assert ("npm", "lodash", "4.17.11") in osv_mock.queries
    assert all(q[0] == "npm" for q in osv_mock.queries)


async def test_file_and_registry_copies_of_a_package_are_both_reported(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {
                "workspaces": ["packages/*"],
                "dependencies": {"lodash": "file:vendor/lodash", "gone": "^1.0.0"},
            },
            "node_modules/lodash": {"resolved": "vendor/lodash", "link": True},
            "node_modules/ui": {"resolved": "packages/ui", "link": True},
            "packages/ui": {"dependencies": {"lodash": "^4.17.0"}},
            "packages/ui/node_modules/lodash": {"version": "4.17.20"},
            "vendor/lodash": {"version": "4.17.20"},
        },
    }

    body = (await _post(api, json.dumps(lock).encode(), "package-lock.json")).json()

    assert osv_mock.queries == [("npm", "lodash", "4.17.20")]  # the registry copy only
    packages = {(p["name"], p["version"]): p for p in body["packages"]}
    assert set(packages) == {("lodash", None), ("lodash", "4.17.20"), ("gone", None)}
    assert packages["lodash", None]["unverifiable_reason"] == "non-registry source (file)"
    assert packages["lodash", None]["findings"] == []
    assert len(packages["lodash", "4.17.20"]["findings"]) == 4
    assert body["summary"]["total_packages"] == 3
    assert body["summary"]["unverifiable_packages"] == 2
    assert body["summary"]["vulnerable_packages"] == 1
    assert (await api.get(f"{SCANS}/{body['id']}")).json() == body


async def test_tarball_url_package_keeps_its_findings_and_warns(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    url = "https://us3r:s3cret@evil.example/x.tgz?token=s3cret"
    lock = {
        "lockfileVersion": 3,
        "packages": {"node_modules/lodash": {"version": "4.17.20", "resolved": url}},
    }

    resp = await _post(api, json.dumps(lock).encode(), "package-lock.json")

    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert osv_mock.queries == [("npm", "lodash", "4.17.20")]
    lodash = _package(body, "lodash")
    assert (lodash["pin_status"], lodash["version"]) == ("pinned", "4.17.20")
    assert len(lodash["findings"]) == 4
    assert body["warnings"] == [
        "the resolved URL isn't a standard https npm registry URL for 1 package, checked as the "
        "public npm package of the same name and version; hosts: evil.example"
    ]
    assert "s3cret" not in resp.text
    assert (await api.get(f"{SCANS}/{body['id']}")).json() == body


# ------------------------------------------------------------------ cache


async def test_second_scan_uses_the_cache(api: httpx.AsyncClient, osv_mock: OsvMock) -> None:
    await _post_manifest(api, "requirements.txt")
    assert sorted(osv_mock.fetched) == sorted(
        [*REQUESTS_FINDINGS, "PYSEC-2026-1872", "PYSEC-2026-1873", "PYSEC-2026-2275"]
    )
    osv_mock.fetched.clear()
    second = await _post_manifest(api, "requirements.txt")
    assert second.status_code == 201
    assert osv_mock.fetched == []  # every record was fresh in the cache
    assert [f["id"] for f in _package(second.json(), "requests")["findings"]] == REQUESTS_FINDINGS


async def test_stale_cache_entry_is_refetched(
    api: httpx.AsyncClient, osv_mock: OsvMock, sessions: async_sessionmaker[AsyncSession]
) -> None:
    await _post_manifest(api, "requirements.txt")
    osv_mock.fetched.clear()
    # OSV now reports a newer `modified` for one id than the cached copy has.
    old = load_vuln("GHSA-9hjg-9r4m-mvj7")
    osv_mock.add_ids(
        "PyPI",
        "requests",
        "2.31.0",
        *[
            (ref["id"], ref["modified"])
            for ref in osv_mock.results[("PyPI", "requests", "2.31.0")]
            if ref["id"] != old["id"]
        ],
        (old["id"], "2026-11-01T00:00:00Z"),
    )
    newer = {**old, "modified": "2026-11-01T00:00:00Z"}
    osv_mock.records[old["id"]] = newer

    assert (await _post_manifest(api, "requirements.txt")).status_code == 201
    assert osv_mock.fetched == [old["id"]]
    async with sessions() as session:
        row = await session.get(OsvVulnerability, old["id"])
        assert row is not None
        assert row.data["modified"] == "2026-11-01T00:00:00Z"


# ------------------------------------------------------------------ OSV edge cases


async def test_detail_404_is_kept_as_unknown(api: httpx.AsyncClient, osv_mock: OsvMock) -> None:
    osv_mock.add_ids("PyPI", "pkg", "1.0", ("GHSA-gone-gone-gone", "2026-01-01T00:00:00Z"))
    osv_mock.missing.add("GHSA-gone-gone-gone")

    body = (await _post(api, b"pkg==1.0\n")).json()

    assert body["status"] == "completed"
    (finding,) = _package(body, "pkg")["findings"]
    assert finding == {
        "id": "GHSA-gone-gone-gone",
        "aliases": [],
        "summary": "details unavailable",
        "severity": "unknown",
        "severity_source": "unavailable",
        "cvss_score": None,
        "cvss_vector": None,
        "cvss_version": None,
        "fixed_versions": [],
        "last_affected": [],
        "recommended_fix": None,
        "fix_available": None,
        "major_upgrade": None,  # no recommended fix
        "url": "https://osv.dev/vulnerability/GHSA-gone-gone-gone",
    }
    package = _package(body, "pkg")
    assert (package["recommended_version"], package["major_upgrade"]) == (None, None)
    assert package["unresolved_findings"] == 1  # never reads as "fixed by upgrading"
    assert body["summary"]["vulnerable_packages"] == 1
    assert body["summary"]["findings_by_severity"]["unknown"] == 1


async def test_withdrawn_advisory_is_not_reported_but_listed_in_warnings(
    api: httpx.AsyncClient, osv_mock: OsvMock, sessions: async_sessionmaker[AsyncSession]
) -> None:
    withdrawn = load_vuln("GHSA-27h2-hvpr-p74q")
    kept = load_vuln("GHSA-9hjg-9r4m-mvj7")
    osv_mock.add("PyPI", "requests", "2.31.0", kept, withdrawn)

    body = (await _post(api, b"requests==2.31.0\n")).json()

    assert [f["id"] for f in _package(body, "requests")["findings"]] == [kept["id"]]
    assert body["warnings"] == ["ignored withdrawn advisories: GHSA-27h2-hvpr-p74q"]
    assert body["summary"]["findings_by_severity"]["medium"] == 1
    async with sessions() as session:  # still cached, for filtering next time
        row = await session.get(OsvVulnerability, withdrawn["id"])
        assert row is not None
        assert row.withdrawn is not None
    got = await api.get(f"{SCANS}/{body['id']}")
    assert got.json()["warnings"] == body["warnings"]


async def test_ghsa_without_fix_merges_pysec_fix(api: httpx.AsyncClient, osv_mock: OsvMock) -> None:
    ghsa = _record("GHSA-aaaa-bbbb-cccc", ["CVE-2026-1"], [])
    pysec = _record("PYSEC-2026-1", ["CVE-2026-1", "GHSA-aaaa-bbbb-cccc"], [{"fixed": "2.0"}])
    osv_mock.add("PyPI", "pkg", "1.0", ghsa, pysec)

    body = (await _post(api, b"pkg==1.0\n")).json()

    (finding,) = _package(body, "pkg")["findings"]
    assert finding["id"] == "GHSA-aaaa-bbbb-cccc"
    assert finding["aliases"] == ["CVE-2026-1", "PYSEC-2026-1"]
    assert finding["fixed_versions"] == ["2.0"]
    assert (finding["recommended_fix"], finding["fix_available"]) == ("2.0", True)
    assert body["summary"]["findings_by_severity"]["critical"] == 1


async def test_fix_warning_is_persisted_in_scan_warnings(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    # `===` pins an arbitrary string, which can't be compared with fixed versions.
    osv_mock.add("PyPI", "requests", "foo-bar", load_vuln("GHSA-9hjg-9r4m-mvj7"))

    body = (await _post(api, b"-r base.txt\nrequests===foo-bar\n")).json()

    (finding,) = _package(body, "requests")["findings"]
    assert (finding["recommended_fix"], finding["fix_available"]) == (None, None)
    assert len(body["warnings"]) == 2
    assert "base.txt" in body["warnings"][0]  # parser warning first
    assert body["warnings"][1].startswith("GHSA-9hjg-9r4m-mvj7: installed PyPI version 'foo-bar'")
    got = await api.get(f"{SCANS}/{body['id']}")
    assert got.json()["warnings"] == body["warnings"]


async def test_local_path_does_not_stop_the_scan_of_the_other_lines(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    osv_mock.add("PyPI", "requests", "2.31.0", load_vuln("GHSA-9wx4-h78v-vm56"))
    resp = await _post(api, b".\norg/TOKEN@github.com/repo\nrequests==2.31.0\n")
    assert resp.status_code == 201, resp.text
    body = resp.json()
    [package] = body["packages"]
    assert (package["name"], len(package["findings"])) == ("requests", 1)
    assert body["warnings"] == [
        f"line {n}: skipped URL or path requirement without #egg= name" for n in (1, 2)
    ]
    assert "TOKEN" not in resp.text


@pytest.mark.parametrize(
    ("filename", "content", "parser_warnings"),
    [
        ("package.json", b"{}", []),
        ("package-lock.json", b'{"lockfileVersion": 3, "packages": {"": {"name": "app"}}}', []),
        ("requirements.txt", b"", []),
        (
            "requirements.txt",
            b"-r base.txt\n",
            ["line 1: skipped include 'base.txt' (only the uploaded file is scanned)"],
        ),
    ],
)
async def test_manifest_without_dependencies_completes_with_a_warning(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    filename: str,
    content: bytes,
    parser_warnings: list[str],
) -> None:
    resp = await _post(api, content, filename)

    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["status"] == "completed"
    assert body["summary"]["total_packages"] == 0
    assert body["warnings"] == [
        *parser_warnings,
        f"no dependencies found in this {filename}, so nothing was checked",
    ]
    assert osv_mock.queries == []
    got = await api.get(f"{SCANS}/{body['id']}")
    assert got.status_code == 200
    assert got.json()["warnings"] == body["warnings"]


@pytest.mark.parametrize(
    ("filename", "form"),
    [("package.json", {}), ("package-lock.json", {"format": "package.json"})],
)
async def test_lockfile_sent_as_package_json_is_422_and_not_saved(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    sessions: async_sessionmaker[AsyncSession],
    filename: str,
    form: dict[str, str],
) -> None:
    content = (MANIFESTS / "package-lock.json").read_bytes()

    resp = await _post(api, content, filename, **form)

    assert resp.status_code == 422, resp.text
    assert resp.headers["content-type"] == PROBLEM
    assert "this is a package-lock.json" in resp.json()["detail"]
    assert "format=package-lock.json" in resp.json()["detail"]
    assert await _scan_count(sessions) == 0
    assert osv_mock.queries == []


@pytest.mark.parametrize(
    ("filename", "form"),
    [("package-lock.json", {}), ("package.json", {"format": "package-lock.json"})],
)
async def test_package_json_sent_as_lockfile_is_422_and_says_how_to_submit_it(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    sessions: async_sessionmaker[AsyncSession],
    filename: str,
    form: dict[str, str],
) -> None:
    content = (MANIFESTS / "package.json").read_bytes()

    resp = await _post(api, content, filename, **form)

    assert resp.status_code == 422, resp.text
    assert resp.headers["content-type"] == PROBLEM
    assert "submit it with format=package.json" in resp.json()["detail"]
    assert await _scan_count(sessions) == 0
    assert osv_mock.queries == []


async def test_no_matching_affected_entry_reports_fix_unknown(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    osv_mock.add("PyPI", "flask", "1.0", load_vuln("GHSA-9hjg-9r4m-mvj7"))  # names requests only

    body = (await _post(api, b"flask==1.0\n")).json()

    (finding,) = _package(body, "flask")["findings"]
    assert (finding["severity"], finding["fix_available"]) == ("medium", None)
    assert body["warnings"] == [
        "GHSA-9hjg-9r4m-mvj7: no affected[] entry for PyPI package flask; fix availability unknown"
    ]


# ------------------------------------------------------------------ local versions


@pytest.mark.parametrize(
    ("pin", "installed", "queried"),
    [
        ("==2.6.0+cu118", "2.6.0+cu118", "2.6.0"),
        ("===2.6.0+cu118", "2.6.0+cu118", "2.6.0"),
        ("==2.6.0+CU.118", "2.6.0+CU.118", "2.6.0"),
        ("==1!2.6.0+cu118", "1!2.6.0+cu118", "1!2.6.0"),
    ],
)
async def test_local_version_is_checked_as_its_public_version(
    api: httpx.AsyncClient, osv_mock: OsvMock, pin: str, installed: str, queried: str
) -> None:
    """OSV sorts 2.6.0+cu118 above 2.6.0, so it misses advisories ending at 2.6.0."""
    advisory = _record("GHSA-aaaa-aaaa-aaaa", [], [{"last_affected": queried}])
    osv_mock.add("PyPI", "pkg", queried, advisory)

    body = (await _post(api, f"pkg{pin}\n".encode())).json()

    assert osv_mock.queries == [("PyPI", "pkg", queried)]
    package = _package(body, "pkg")
    assert package["version"] == installed  # reported as written
    assert [f["id"] for f in package["findings"]] == ["GHSA-aaaa-aaaa-aaaa"]
    assert body["summary"]["vulnerable_packages"] == 1
    assert (await api.get(f"{SCANS}/{body['id']}")).json() == body


async def test_non_pep440_version_with_plus_is_sent_unchanged(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    body = (await _post(api, b"pkg===foo+bar\n")).json()
    assert osv_mock.queries == [("PyPI", "pkg", "foo+bar")]
    assert _package(body, "pkg")["version"] == "foo+bar"


async def test_npm_build_metadata_is_sent_unchanged(
    api: httpx.AsyncClient, osv_mock: OsvMock
) -> None:
    content = b'{"dependencies": {"pkg": "1.2.3+build.5"}}'
    body = (await _post(api, content, "package.json")).json()
    assert osv_mock.queries == [("npm", "pkg", "1.2.3+build.5")]
    assert _package(body, "pkg")["version"] == "1.2.3+build.5"


# ------------------------------------------------------------------ failures


async def _assert_failed(api: httpx.AsyncClient, resp: httpx.Response, status: int) -> Body:
    assert resp.status_code == status, resp.text
    assert resp.headers["content-type"] == PROBLEM
    problem: Body = resp.json()
    scan = (await api.get(f"{SCANS}/{problem['scan_id']}")).json()
    assert scan["status"] == "failed"
    assert scan["completed_at"] is not None
    # A failed scan never reads as "no vulnerabilities".
    assert (scan["summary"], scan["packages"]) == (None, [])
    return {"problem": problem, "scan": scan}


async def test_osv_unavailable_marks_scan_failed(api: httpx.AsyncClient, osv_mock: OsvMock) -> None:
    osv_mock.querybatch.mock(side_effect=None, return_value=httpx.Response(503))
    resp = await _post(api, b"requests==2.31.0\n")
    result = await _assert_failed(api, resp, 502)
    assert result["problem"]["detail"] == "OSV querybatch: HTTP 503 after 4 attempt(s)"
    assert result["scan"]["error"] == result["problem"]["detail"]
    assert osv_mock.querybatch.call_count == 4


async def test_detail_failure_marks_scan_failed(api: httpx.AsyncClient, osv_mock: OsvMock) -> None:
    osv_mock.details.mock(side_effect=None, return_value=httpx.Response(500))
    resp = await _post(api, b"requests==2.31.0\n")
    result = await _assert_failed(api, resp, 502)
    assert "HTTP 500" in result["scan"]["error"]


async def test_one_deadline_spans_querybatch_and_details(
    settings: Settings, sessions: async_sessionmaker[AsyncSession], respx_mock: respx.MockRouter
) -> None:
    """Each OSV call alone fits the budget; together they don't → 502, scan failed."""
    app = create_app(settings.model_copy(update={"osv_total_timeout": 0.3}))
    app.dependency_overrides[get_sessionmaker] = lambda: sessions
    osv_mock = OsvMock(respx_mock)

    async def slow(_: httpx.Request) -> None:
        await asyncio.sleep(0.2)

    osv_mock.before_querybatch = slow
    osv_mock.before_detail = slow
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as api:
            resp = await _post(api, b"requests==2.31.0\n")
            result = await _assert_failed(api, resp, 502)
    assert "0.3s overall deadline" in result["scan"]["error"]
    assert osv_mock.querybatch.call_count == 1  # querybatch itself finished in time


async def test_unexpected_error_marks_scan_failed(
    api: httpx.AsyncClient, osv_mock: OsvMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_: object, **__: object) -> None:
        raise RuntimeError("bug")

    monkeypatch.setattr("app.services.scan_service.dedupe_by_alias", boom)
    resp = await _post(api, b"requests==2.31.0\n")
    result = await _assert_failed(api, resp, 500)
    assert result["problem"]["title"] == "Scan failed"
    assert result["scan"]["error"] == "internal error"  # no internals leak


# ------------------------------------------------------------------ limits


async def test_more_than_max_dependencies_is_413(
    api: httpx.AsyncClient, osv_mock: OsvMock, sessions: async_sessionmaker[AsyncSession]
) -> None:
    content = "".join(f"pkg{i}==1.0\n" for i in range(5001)).encode()
    resp = await _post(api, content)
    assert resp.status_code == 413
    assert resp.headers["content-type"] == PROBLEM
    assert "5001 dependencies" in resp.json()["detail"]
    assert "limit is 5000" in resp.json()["detail"]
    assert not osv_mock.querybatch.called
    assert await _scan_count(sessions) == 0


@pytest.fixture
async def small_api(
    settings: Settings, sessions: async_sessionmaker[AsyncSession]
) -> AsyncIterator[tuple[FastAPI, httpx.AsyncClient]]:
    app = create_app(
        settings.model_copy(update={"max_dependencies_per_scan": 3, "max_upload_bytes": 300})
    )
    app.dependency_overrides[get_sessionmaker] = lambda: sessions
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
            yield app, client


async def test_dependency_limit_counts_after_dedupe_and_is_inclusive(
    small_api: tuple[FastAPI, httpx.AsyncClient], osv_mock: OsvMock
) -> None:
    _, api = small_api
    # 4 lines, but a==1 appears twice → 3 dependencies (unverifiable counts too).
    ok = await _post(api, b"a==1\nA==1\nb==1\nc>=2\n")
    assert ok.status_code == 201, ok.text
    over = await _post(api, b"a==1\nb==1\nc==1\nd>=2\n")
    assert over.status_code == 413


BODY_LIMIT = 300 + 64 * 1024  # small_api's max_upload_bytes + the default multipart allowance


async def test_content_length_over_limit_is_rejected_before_parsing(
    small_api: tuple[FastAPI, httpx.AsyncClient], osv_mock: OsvMock
) -> None:
    _, api = small_api
    # Not even valid multipart: had anything tried to parse it, this would be a 400/422.
    resp = await api.post(
        SCANS,
        content=b"x" * (BODY_LIMIT + 1),
        headers={"content-type": "multipart/form-data; boundary=zzz"},
    )
    assert resp.status_code == 413
    assert resp.headers["content-type"] == PROBLEM
    assert resp.json()["detail"] == (
        f"request body is {BODY_LIMIT + 1} bytes; the limit is {BODY_LIMIT} bytes"
    )
    assert not osv_mock.querybatch.called


async def test_file_exactly_at_upload_limit_is_accepted(
    small_api: tuple[FastAPI, httpx.AsyncClient], osv_mock: OsvMock
) -> None:
    """The multipart wrapping pushes Content-Length past 300; the allowance absorbs it."""
    _, api = small_api
    content = b"a==1\n" + b"#" * 295  # a pin plus a comment line
    assert len(content) == 300  # exactly max_upload_bytes
    resp = await _post(api, content)
    assert int(resp.request.headers["content-length"]) > 300
    assert resp.status_code == 201, resp.text


async def test_file_over_limit_within_allowance_is_rejected_by_the_file_check(
    small_api: tuple[FastAPI, httpx.AsyncClient], osv_mock: OsvMock
) -> None:
    _, api = small_api
    resp = await _post(api, b"a==1\n" + b"#" * 296)  # 301 bytes
    assert resp.status_code == 413
    assert resp.json()["detail"] == "upload is larger than 300 bytes"
    assert not osv_mock.querybatch.called


async def test_chunked_upload_over_limit_is_rejected_by_the_file_check(
    small_api: tuple[FastAPI, httpx.AsyncClient], osv_mock: OsvMock
) -> None:
    _, api = small_api
    boundary = "b0undary"
    body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="file"; filename="requirements.txt"\r\n\r\n'
        + "a==1\n" * 70  # 350 bytes
        + f"\r\n--{boundary}--\r\n"
    ).encode()

    async def chunks() -> AsyncIterator[bytes]:  # no Content-Length → chunked
        yield body

    resp = await api.post(
        SCANS,
        content=chunks(),
        headers={"content-type": f"multipart/form-data; boundary={boundary}"},
    )
    assert resp.status_code == 413
    assert resp.json()["detail"] == "upload is larger than 300 bytes"


async def test_chunked_upload_over_body_limit_stops_reading_and_saves_nothing(
    small_api: tuple[FastAPI, httpx.AsyncClient],
    osv_mock: OsvMock,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    """No Content-Length: the middleware counts bytes and stops at BODY_LIMIT (step 7)."""
    _, api = small_api
    boundary = "b0undary"
    head = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="file"; filename="requirements.txt"\r\n\r\n'
    ).encode()
    chunk = b"#" * 8192
    total_chunks = 40  # ~320 KiB, far past BODY_LIMIT (~64 KiB)
    consumed = 0

    async def chunks() -> AsyncIterator[bytes]:
        nonlocal consumed
        yield head
        for _ in range(total_chunks):
            consumed += 1
            yield chunk
        yield f"\r\n--{boundary}--\r\n".encode()

    resp = await api.post(
        SCANS,
        content=chunks(),
        headers={"content-type": f"multipart/form-data; boundary={boundary}"},
    )
    assert "content-length" not in resp.request.headers
    assert resp.status_code == 413
    assert resp.headers["content-type"] == PROBLEM
    assert resp.json()["detail"] == (f"request body is larger than the limit of {BODY_LIMIT} bytes")
    # Reading stopped at the first chunk that took the total past the limit.
    assert consumed == (BODY_LIMIT - len(head)) // len(chunk) + 1
    assert not osv_mock.querybatch.called
    assert await _scan_count(sessions) == 0


# ------------------------------------------------------------------ client errors


@pytest.mark.parametrize(
    ("filename", "content", "form", "status"),
    [
        ("notes.xyz", b"hello", {}, 415),
        ("requirements.txt", b"a==1\n", {"format": "gemfile"}, 415),
        ("package.json", b"{not json", {}, 422),
        ("package-lock.json", (MANIFESTS / "package-lock-v1.json").read_bytes(), {}, 422),
        ("requirements.txt", b"\xff\xfe\xfa\x00\xd8", {"format": "requirements.txt"}, 422),
    ],
)
async def test_bad_manifests_are_problem_json_and_not_saved(
    api: httpx.AsyncClient,
    osv_mock: OsvMock,
    sessions: async_sessionmaker[AsyncSession],
    filename: str,
    content: bytes,
    form: dict[str, str],
    status: int,
) -> None:
    resp = await _post(api, content, filename, **form)
    assert resp.status_code == status, resp.text
    assert resp.headers["content-type"] == PROBLEM
    assert not osv_mock.querybatch.called
    assert await _scan_count(sessions) == 0


async def test_unknown_scan_is_404(api: httpx.AsyncClient) -> None:
    scan_id = uuid.uuid4()
    resp = await api.get(f"{SCANS}/{scan_id}")
    assert resp.status_code == 404
    assert resp.headers["content-type"] == PROBLEM
    assert resp.json()["detail"] == f"scan {scan_id} not found"


@pytest.mark.parametrize(
    ("method", "path", "status"),
    [
        ("GET", f"{SCANS}/not-a-uuid", 422),
        ("POST", SCANS, 422),  # no file field
        ("GET", "/api/v1/nope", 404),
        ("DELETE", f"{SCANS}/{uuid.UUID(int=0)}", 405),
    ],
)
async def test_framework_errors_are_problem_json(
    api: httpx.AsyncClient, method: str, path: str, status: int
) -> None:
    resp = await api.request(method, path)
    assert resp.status_code == status
    assert resp.headers["content-type"] == PROBLEM
    assert resp.json()["status"] == status


# ------------------------------------------------------------------ shared http client


async def test_requests_reuse_the_single_lifespan_http_client(
    api_app: FastAPI, api: httpx.AsyncClient, osv_mock: OsvMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    lifespan_client: httpx.AsyncClient = api_app.state.http_client
    seen: list[str] = []

    async def record(request: httpx.Request) -> None:
        seen.append(request.url.path)

    lifespan_client.event_hooks["request"].append(record)

    created: list[object] = []
    original_init = httpx.AsyncClient.__init__

    def counting_init(self: httpx.AsyncClient, *args: Any, **kwargs: Any) -> None:
        created.append(self)
        original_init(self, *args, **kwargs)

    monkeypatch.setattr(httpx.AsyncClient, "__init__", counting_init)

    for _ in range(2):
        assert (await _post(api, b"requests==2.31.0\n")).status_code == 201

    assert created == []  # no client per request
    assert seen.count("/v1/querybatch") == 2  # both scans went through the lifespan client
    assert not lifespan_client.is_closed


async def test_scan_service_dependency_wraps_the_lifespan_client(
    api_app: FastAPI, api: httpx.AsyncClient
) -> None:
    service = get_scan_service(
        api_app.state.settings, api_app.state.http_client, api_app.state.sessionmaker
    )
    assert service.osv.client.http is api_app.state.http_client
