"""Randomly damaged advisories must never raise (F15a), or one of them would fail the whole scan."""

import copy
import json
import random
from typing import Any

import httpx
import pytest
import respx

from app.clients.osv import OsvClient
from app.core.config import Settings
from app.core.types import JsonObject
from app.parsers.base import Ecosystem
from app.services.findings import (
    candidate_from_record,
    candidate_unavailable,
    collect_warnings,
    dedupe_by_alias,
)
from tests.conftest import OSV_TEST_BASE_URL
from tests.osv_fixtures import OSV_FIXTURES, load_osv

VULN = f"{OSV_TEST_BASE_URL}/v1/vulns/"
SOURCES = sorted(
    str(path.relative_to(OSV_FIXTURES))
    for folder in ("vulns", "synthetic")
    for path in (OSV_FIXTURES / folder).glob("*.json")
)
# Any: replaces a value of any type in the JSON.
HOSTILE: list[Any] = [
    None,
    True,
    0,
    -1,
    1.5,
    10**400,
    "",
    " ",
    "9" * 5_000,
    "1.0+" + "9" * 5_000,
    "1.0.0-" + "9" * 5_000,
    "9" * 5_000 + "!1.0",
    "a\x00b",
    "\ud800",
    "CVSS:3.1/AV:N",
    "CVSS:4.0/",
    "\u2028",
    [],
    {},
    [[]],
    [None],
    {"type": []},
    [{"fixed": "9" * 5_000}],
]


def _containers(value: Any) -> list[Any]:
    found: list[Any] = []
    stack = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, dict | list) and current:
            found.append(current)
            stack.extend(current.values() if isinstance(current, dict) else current)
    return found


def mutate(record: JsonObject, rng: random.Random) -> JsonObject:
    """A copy with one to four values replaced, removed, doubled or wrapped."""
    mutated = copy.deepcopy(record)
    for _ in range(rng.randint(1, 4)):
        containers = _containers(mutated)
        if not containers:
            break
        target = rng.choice(containers)
        key = rng.choice(list(target) if isinstance(target, dict) else range(len(target)))
        match rng.randrange(4):
            case 0 | 1:
                target[key] = copy.deepcopy(rng.choice(HOSTILE))
            case 2:
                del target[key]
            case _:
                target[key] = [target[key], copy.deepcopy(target[key])]
    return mutated


def _packages(record: JsonObject) -> list[tuple[Ecosystem, str]]:
    packages = {
        (Ecosystem(entry["package"]["ecosystem"]), entry["package"]["name"].lower())
        for entry in record["affected"]
        if entry["package"]["ecosystem"] in set(Ecosystem)
    }
    return sorted(packages)


@pytest.mark.parametrize("source", SOURCES)
def test_mutated_advisories_always_give_a_finding(source: str) -> None:
    rng = random.Random(source)  # noqa: S311 - the seed makes a failure repeatable
    original: JsonObject = load_osv(source)
    packages = _packages(original)
    assert packages
    for _ in range(300):
        record = mutate(original, rng)
        for ecosystem, name in packages:
            candidates = [
                candidate_from_record("X", record, ecosystem, name, "1.0.0"),
                candidate_unavailable("Y"),
            ]
            findings = dedupe_by_alias(candidates, ecosystem, name, "1.0.0")
            assert {"X", "Y"} <= {vuln_id for f in findings for vuln_id in (f.vuln_id, *f.aliases)}
            collect_warnings([], findings)


@pytest.mark.parametrize("source", SOURCES)
async def test_mutated_responses_are_read_or_reported(
    source: str, respx_mock: respx.MockRouter, settings: Settings
) -> None:
    """Also damages the bytes of the response, so that it isn't always JSON."""
    rng = random.Random(source)  # noqa: S311
    original: JsonObject = load_osv(source)
    bodies: dict[str, bytes] = {}
    for number in range(150):
        body = bytearray(json.dumps({**mutate(original, rng), "id": f"M-{number}"}).encode())
        if number % 3 == 0:
            for _ in range(rng.randint(1, 5)):
                body[rng.randrange(len(body))] = rng.randrange(256)
        bodies[f"M-{number}"] = bytes(body)
    respx_mock.get(url__startswith=VULN).mock(
        side_effect=lambda request: httpx.Response(
            200, content=bodies[request.url.path.rsplit("/", 1)[1]]
        )
    )
    async with httpx.AsyncClient(base_url=OSV_TEST_BASE_URL) as http:
        details = await OsvClient(http, settings).get_vulns(list(bodies))

    assert sorted([*details.records, *details.unreadable]) == sorted(bodies)
    assert details.missing == []
    assert details.records
    assert details.unreadable
    for vuln_id, record in details.records.items():
        assert record["id"] == vuln_id
        json.dumps(record, ensure_ascii=False, allow_nan=False).encode()  # can be stored
