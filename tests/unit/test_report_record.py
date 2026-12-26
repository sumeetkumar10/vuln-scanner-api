"""Only the fields the report needs are kept of an advisory (F15b), and the report can't tell."""

import ast
import gc
import json
import random
import tracemalloc
from pathlib import Path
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
                "database_specific": {},
            }
            for name in ("Some_Pkg", "b")
        ],
    }


# ------------------------------------------------------------------ nothing outlives a scan


def _one_scan(number: int) -> None:
    """2,000 advisories with short text that no other scan has, handled as in a scan."""
    shared: dict[str, str] = {}
    kept = []
    for i in range(2_000):
        unique = f"{number}-{i}"
        entry = {
            "package": {"ecosystem": "PyPI", "name": "pkg"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": f"1.{unique}"}]}],
            "severity": [{"type": f"T-{unique}", f"key-{unique}": "x"}],
        }
        record = {"id": f"ADV-{unique}", "aliases": [f"CVE-{unique}"], "affected": [entry]}
        kept.append(report_record(record, {(Ecosystem.PYPI, "pkg")}, shared))
    for small in kept[:20]:
        _candidate(small, (Ecosystem.PYPI, "pkg"), "1.0")


def test_memory_returns_to_where_it_started_after_each_scan() -> None:
    """Python 3.12.3 never frees interned text, so a global table would grow with every scan."""
    _one_scan(0)  # fills caches that have a fixed size
    gc.collect()
    tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        for number in range(1, 6):
            _one_scan(number)
        gc.collect()
        grown = tracemalloc.get_traced_memory()[0] - before
    finally:
        tracemalloc.stop()
    assert grown < 200_000, f"{grown:,} bytes are still in use after 5 scans"


def test_text_is_never_interned() -> None:
    """Whether interned text is freed depends on the patch version, so the test above can't tell
    on every Python.
    """
    app = Path(__file__).resolve().parents[2] / "app"
    files = list(app.rglob("*.py"))
    assert files
    for path in files:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            used = (isinstance(node, ast.Attribute) and node.attr == "intern") or (
                isinstance(node, ast.ImportFrom)
                and node.module == "sys"
                and any(alias.name == "intern" for alias in node.names)
            )
            assert not used, f"{path} uses sys.intern"


def test_equal_short_text_is_shared_within_a_scan() -> None:
    def parsed(vuln_id: str) -> JsonObject:
        entry = {
            "package": {"ecosystem": "PyPI", "name": "pkg"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0.0.1"}]}],
        }
        record: JsonObject = json.loads(json.dumps({"id": vuln_id, "affected": [entry]}))
        return record

    shared: dict[str, str] = {}
    packages = {(Ecosystem.PYPI, "pkg")}
    [a], [b] = (report_record(parsed(i), packages, shared)["affected"] for i in ("A", "B"))
    assert a == b
    [event_a], [event_b] = a["ranges"][0]["events"], b["ranges"][0]["events"]
    assert event_a["introduced"] is event_b["introduced"]
    assert next(iter(event_a)) is next(iter(event_b))
