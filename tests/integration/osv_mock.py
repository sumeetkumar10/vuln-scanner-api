"""A respx-backed fake OSV API built from the frozen fixtures (never the network).

* querybatch answers each query from ``results``: by default the real capture in
  ``fixtures/osv/querybatch/real_response.json``; any other package has no vulns.
* GET /v1/vulns/{id} serves ``records`` (test-provided), else the committed record
  from ``fixtures/osv/vulns/`` or ``synthetic/``; ids in ``missing`` return 404 and
  ids in ``bodies`` return exactly those bytes.
"""

import json
import re
from collections.abc import Awaitable, Callable
from pathlib import Path

import httpx
import respx

from app.core.types import JsonObject
from tests.conftest import OSV_TEST_BASE_URL
from tests.osv_fixtures import OSV_FIXTURES, load_osv

type QueryKey = tuple[str, str, str]  # (ecosystem, name, version)
type Hook = Callable[[httpx.Request], Awaitable[None]]


def _real_results() -> dict[QueryKey, list[JsonObject]]:
    request = load_osv("querybatch/real_request.json")
    response = load_osv("querybatch/real_response.json")
    results: dict[QueryKey, list[JsonObject]] = {}
    for query, result in zip(request["queries"], response["results"], strict=True):
        key = (query["package"]["ecosystem"], query["package"]["name"], query["version"])
        results[key] = list(result.get("vulns", []))
    return results


def _fixture_record(vuln_id: str) -> JsonObject | None:
    for folder in ("vulns", "synthetic"):
        path: Path = OSV_FIXTURES / folder / f"{vuln_id}.json"
        if path.is_file():
            record: JsonObject = json.loads(path.read_text(encoding="utf-8"))
            return record
    return None


class OsvMock:
    def __init__(self, router: respx.MockRouter) -> None:
        self.results = _real_results()
        self.records: dict[str, JsonObject] = {}
        self.missing: set[str] = set()
        self.bodies: dict[str, bytes] = {}
        self.queries: list[QueryKey] = []  # every query sent, in order
        self.fetched: list[str] = []  # every detail id requested, in order
        self.before_querybatch: Hook | None = None
        self.before_detail: Hook | None = None
        self.querybatch = router.post(f"{OSV_TEST_BASE_URL}/v1/querybatch").mock(
            side_effect=self._querybatch
        )
        self.details = router.get(url__regex=rf"^{re.escape(OSV_TEST_BASE_URL)}/v1/vulns/").mock(
            side_effect=self._detail
        )

    def add(self, ecosystem: str, name: str, version: str, *vulns: JsonObject) -> None:
        """Make querybatch return these records (by id + modified) for the package."""
        self.results[(ecosystem, name, version)] = [
            {"id": v["id"], "modified": v["modified"]} for v in vulns
        ]
        for vuln in vulns:
            self.records[vuln["id"]] = vuln

    def add_ids(self, ecosystem: str, name: str, version: str, *refs: tuple[str, str]) -> None:
        self.results[(ecosystem, name, version)] = [{"id": i, "modified": m} for i, m in refs]

    async def _querybatch(self, request: httpx.Request) -> httpx.Response:
        if self.before_querybatch is not None:
            await self.before_querybatch(request)
        results = []
        for query in json.loads(request.content)["queries"]:
            key = (query["package"]["ecosystem"], query["package"]["name"], query["version"])
            self.queries.append(key)
            vulns = self.results.get(key, [])
            results.append({"vulns": vulns} if vulns else {})
        return httpx.Response(200, json={"results": results})

    async def _detail(self, request: httpx.Request) -> httpx.Response:
        if self.before_detail is not None:
            await self.before_detail(request)
        vuln_id = request.url.path.rsplit("/", 1)[-1]
        self.fetched.append(vuln_id)
        if vuln_id in self.missing:
            return httpx.Response(404, json={"code": 5, "message": "Bug not found."})
        if vuln_id in self.bodies:
            return httpx.Response(200, content=self.bodies[vuln_id])
        record = self.records.get(vuln_id) or _fixture_record(vuln_id)
        if record is None:
            raise AssertionError(f"test asked OSV for unknown id {vuln_id}")
        return httpx.Response(200, json=record)
