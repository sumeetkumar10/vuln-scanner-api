"""Only the fields the report needs are kept of an advisory (F15b), and the report can't tell."""

import json
import random
from typing import Any

import pytest

from app.core.types import JsonObject
from app.parsers.base import Ecosystem
from app.services.findings import Candidate, candidate_from_record, dedupe_by_alias
from app.services.osv_record import is_withdrawn, matching_affected, report_record
from tests.osv_fixtures import load_osv, load_vuln
from tests.unit.test_advisory_mutations import SOURCES, mutate

type Package = tuple[Ecosystem, str]


class RemovedFieldError(AssertionError):
    """Not a KeyError, which the code under test could handle."""


class Strict(dict[str, Any]):  # Any: JSON values
    """A kept object that fails when a field is read that the full one had."""

    def __init__(self, kept: JsonObject, removed: set[str]) -> None:
        super().__init__(kept)
        self._removed = removed

    def _check(self, key: object) -> None:
        if key in self._removed:
            raise RemovedFieldError(
                f"{key!r} is read for the report, but report_record() doesn't keep it"
            )

    def get(self, key: str, default: Any = None) -> Any:
        self._check(key)
        return super().get(key, default)

    def __getitem__(self, key: str) -> Any:
        self._check(key)
        return super().__getitem__(key)

    def __contains__(self, key: object) -> bool:
        self._check(key)
        return super().__contains__(key)


def _strict(kept: JsonObject, full: JsonObject) -> Strict:
    return Strict(kept, set(full if isinstance(full, dict) else ()) - set(kept))


def _strict_record(record: JsonObject, packages: set[Package]) -> JsonObject:
    """What is kept of ``record``; every object in it that was reduced is a ``Strict``."""
    kept = report_record(record, packages)
    if "database_specific" in kept:
        kept["database_specific"] = _strict(kept["database_specific"], record["database_specific"])
    if "affected" in kept:
        wanted = {id(entry) for p in packages for entry in matching_affected(record, *p)}
        full = record["affected"] if wanted else []
        kept["affected"] = [
            _strict({**entry, "package": _strict(entry["package"], original["package"])}, original)
            for entry, original in zip(
                kept["affected"], (e for e in full if id(e) in wanted), strict=True
            )
        ]
    return _strict(kept, record)


def _packages(record: JsonObject) -> list[Package]:
    return sorted(
        {
            (Ecosystem(entry["package"]["ecosystem"]), entry["package"]["name"].lower())
            for entry in record["affected"]
            if entry["package"]["ecosystem"] in set(Ecosystem)
        }
    )


def _candidate(record: JsonObject, package: Package, version: str) -> Candidate:
    return candidate_from_record("X", record, *package, version)


@pytest.mark.parametrize("source", SOURCES)
def test_report_code_reads_only_kept_fields_and_gives_the_same_result(source: str) -> None:
    """Real, synthetic and damaged advisories."""
    rng = random.Random(source)  # noqa: S311
    original: JsonObject = load_osv(source)
    packages = _packages(original)
    for record in [original, *(mutate(original, rng) for _ in range(150))]:
        full = json.dumps(record)
        kept = _strict_record(record, set(packages))
        assert is_withdrawn(kept) == is_withdrawn(record)
        for package in [*packages, (Ecosystem.PYPI, "not-in-the-record")]:
            for version in ("0.0.1", "2.31.0"):
                expected = _candidate(record, package, version)
                assert _candidate(kept, package, version) == expected
                assert dedupe_by_alias([expected], *package, version)
        assert json.dumps(record) == full  # it is still cached as it was


def test_reading_a_removed_field_is_noticed() -> None:
    record = load_vuln("GHSA-9hjg-9r4m-mvj7")
    kept = _strict_record(record, {(Ecosystem.PYPI, "requests")})
    for field in ("details", "references", "published", "modified"):
        with pytest.raises(RemovedFieldError, match=field):
            kept.get(field)
    with pytest.raises(RemovedFieldError):
        kept["database_specific"].get("cwe_ids")
    entry = record["affected"][0] | {"versions": ["1.0"]}
    entry["package"] = entry["package"] | {"purl": "pkg:pypi/requests"}
    kept = _strict_record({**record, "affected": [entry]}, {(Ecosystem.PYPI, "requests")})
    with pytest.raises(RemovedFieldError, match="versions"):
        kept["affected"][0].get("versions")
    with pytest.raises(RemovedFieldError, match="purl"):
        kept["affected"][0]["package"].get("purl")


def test_what_is_kept() -> None:
    def entry(name: str, ecosystem: str = "PyPI") -> JsonObject:
        return {
            "package": {"name": name, "ecosystem": ecosystem, "purl": "pkg:x"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "2"}]}],
            "severity": [{"type": "CVSS_V3", "score": "x"}],
            "versions": ["1.0", "1.1"],
            "database_specific": {"source": "s"},
        }

    record: JsonObject = {
        "id": "X",
        "modified": "2026-01-01T00:00:00Z",
        "aliases": ["CVE-1"],
        "details": "first line\nsecond line",
        "severity": [],
        "references": [{"url": "u"}],
        "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-1"]},
        "affected": [entry("Some_Pkg"), entry("other"), entry("some-pkg", "npm"), None, entry("b")],
    }
    kept = report_record(record, {(Ecosystem.PYPI, "some-pkg"), (Ecosystem.PYPI, "b")})
    assert kept == {
        "id": "X",
        "aliases": ["CVE-1"],
        "summary": "first line",
        "severity": [],
        "database_specific": {"severity": "HIGH"},
        "affected": [
            {
                "package": {"name": name, "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "2"}]}],
                "severity": [{"type": "CVSS_V3", "score": "x"}],
            }
            for name in ("Some_Pkg", "b")
        ],
    }
