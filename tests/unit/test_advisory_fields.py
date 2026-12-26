"""Malformed advisory fields (F16): never a hidden finding, never "no fix" without proof."""

import ast
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.core.advisory import read_withdrawn
from app.core.types import JsonObject
from app.parsers.base import Ecosystem
from app.repositories.vuln_cache_repository import _row
from app.services.findings import candidate_from_record, candidate_unavailable, dedupe_by_alias
from app.services.fixed_versions import FixInfo, extract
from app.services.osv_record import is_withdrawn, report_record

PYPI = Ecosystem.PYPI
NPM = Ecosystem.NPM
MODIFIED = "2026-01-01T00:00:00Z"

type Json = object


# ------------------------------------------------------------------ withdrawn


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-01-02T00:00:00Z", datetime(2026, 1, 2, tzinfo=UTC)),
        ("2026-01-02T02:00:00+02:00", datetime(2026, 1, 2, tzinfo=UTC)),
        ("2026-01-02T00:00:00.123456789Z", datetime(2026, 1, 2, 0, 0, 0, 123456, tzinfo=UTC)),
    ],
)
def test_valid_withdrawn_timestamp(value: str, expected: datetime) -> None:
    assert read_withdrawn({"withdrawn": value}) == (expected, False)


@pytest.mark.parametrize("record", [{}, {"withdrawn": None}], ids=["missing", "null"])
def test_not_withdrawn(record: JsonObject) -> None:
    assert read_withdrawn(record) == (None, False)


INVALID_WITHDRAWN = [
    "false",
    "",
    " ",
    "true",
    "soon",
    "2026-01-02",  # no time, so no timezone either
    "2026-01-02T00:00:00",  # no timezone
    "2026-13-02T00:00:00Z",
    0,
    1767312000,
    False,
    True,
    [],
    ["2026-01-02T00:00:00Z"],
    {},
]


@pytest.mark.parametrize("value", INVALID_WITHDRAWN, ids=repr)
def test_anything_else_is_invalid_for_the_report_and_the_cache(value: Json) -> None:
    record: JsonObject = {"id": "X", "modified": MODIFIED, "withdrawn": value}
    assert read_withdrawn(record) == (None, True)
    assert read_withdrawn(report_record(record, set())) == (None, True)  # as the report sees it
    assert _row(record) is None  # not cached


NOW = datetime(2026, 6, 1, 12, tzinfo=UTC)


@pytest.mark.parametrize(
    ("at", "withdrawn"),
    [
        (NOW - timedelta(microseconds=1), True),
        (NOW, True),
        (NOW + timedelta(microseconds=1), False),
        (datetime(2099, 1, 1, tzinfo=UTC), False),
    ],
    ids=["before", "exactly-now", "a-microsecond-later", "2099"],
)
def test_withdrawn_in_the_future_is_invalid(at: datetime, withdrawn: bool) -> None:
    record: JsonObject = {"id": "X", "modified": MODIFIED, "withdrawn": at.isoformat()}
    assert read_withdrawn(record, NOW) == (at if withdrawn else None, not withdrawn)
    assert is_withdrawn(report_record(record, set()), NOW) is withdrawn
    assert (_row(record, NOW) is not None) is withdrawn


def test_without_a_time_the_future_starts_at_the_current_one() -> None:
    assert read_withdrawn({"withdrawn": "2099-01-01T00:00:00Z"}) == (None, True)


def test_the_app_always_passes_the_time_of_the_scan() -> None:
    """Without it, the report and the cache could disagree. The default is only for tests."""
    calls = 0
    for path in (Path(__file__).resolve().parents[2] / "app").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "id", getattr(node.func, "attr", None))
            if name in ("read_withdrawn", "is_withdrawn", "_row"):
                calls += 1
                assert len(node.args) == 2, f"{path}:{node.lineno}: {name}() without the time"
    assert calls >= 5


# ------------------------------------------------------------------ fix_available


def _range(*events: Json, kind: Json = "ECOSYSTEM") -> JsonObject:
    return {"type": kind, "events": list(events)}


def _entry(*ranges: Json, name: str = "pkg", ecosystem: Ecosystem = PYPI) -> JsonObject:
    return {"package": {"ecosystem": ecosystem.value, "name": name}, "ranges": list(ranges)}


def _record(*entries: Json, vuln_id: str = "X", aliases: tuple[str, ...] = ()) -> JsonObject:
    return {"id": vuln_id, "aliases": list(aliases), "affected": list(entries)}


def _available(record: JsonObject, installed: str = "1.0") -> bool | None:
    """Also checks that the reduced copy used in a scan gives the same answer."""
    info = extract(record, PYPI, "pkg", installed)
    assert extract(report_record(record, {(PYPI, "pkg")}), PYPI, "pkg", installed) == info
    assert (info.recommended_fix is not None) == (info.fix_available is True)
    return info.fix_available


START = {"introduced": "0"}
OLD_FIX = _range(START, {"fixed": "0.5"})  # readable; its fix is below the installed 1.0
NEW_FIX = _range(START, {"fixed": "2.0"})
GIT = _range(START, {"fixed": "a1b2c3d4"}, kind="GIT")
LAST = _range(START, {"last_affected": "1.0"})
PACKAGE = {"package": {"ecosystem": "PyPI", "name": "pkg"}}


@pytest.mark.parametrize(
    "record",
    [
        _record(_entry(_range(START))),
        _record(_entry(OLD_FIX)),
        _record(_entry(_range(START, {"fixed": "1.0"}))),  # the installed version itself
        _record(_entry(_range(START, {"fixed": "0.5"}, kind="SEMVER"))),
        _record(_entry(_range(START, {"fixed": "0.5"}, {"introduced": "0.8"}))),
        _record(_entry(OLD_FIX, _range(START))),
        _record(_entry(OLD_FIX), _entry(_range(START))),
        _record(_entry(OLD_FIX) | {"versions": ["1.0"]}),
        _record(_entry(OLD_FIX), _entry(GIT, name="other")),  # another package doesn't matter
    ],
    ids=[
        "no-fix-listed",
        "older-fix",
        "fix-is-installed",
        "semver",
        "introduced-again",
        "two-ranges",
        "two-entries",
        "with-versions",
        "other-package",
    ],
)
def test_no_fix_is_claimed_with_proof(record: JsonObject) -> None:
    assert _available(record) is False


# No range of these proves that there is no fix. Each is also combined with good ranges below.
UNPROVEN: dict[str, JsonObject] = {
    "git-only": _entry(GIT),
    "git-without-fix": _entry(_range(START, kind="GIT")),
    "ranges-missing": dict(PACKAGE),
    "ranges-null": {**PACKAGE, "ranges": None},
    "ranges-empty": _entry(),
    "ranges-text": {**PACKAGE, "ranges": "nope"},
    "ranges-object": {**PACKAGE, "ranges": OLD_FIX},
    "versions-only": {**PACKAGE, "versions": ["1.0"]},
    "range-not-an-object": _entry("nope"),
    "range-null": _entry(None),
    "type-missing": _entry({"events": [START]}),
    "type-unknown": _entry(_range(START, kind="OTHER")),
    "type-lower-case": _entry(_range(START, kind="ecosystem")),
    "type-not-text": _entry(_range(START, kind=["ECOSYSTEM"])),
    "events-missing": _entry({"type": "ECOSYSTEM"}),
    "events-null": _entry({"type": "ECOSYSTEM", "events": None}),
    "events-empty": _entry(_range()),
    "events-object": _entry({"type": "ECOSYSTEM", "events": START}),
    "event-not-an-object": _entry(_range(START, "fixed")),
    "event-empty": _entry(_range(START, {})),
    "event-unknown": _entry(_range(START, {"Fixed": "2.0"})),
    "event-with-two-keys": _entry(_range({"introduced": "0", "fixed": "0.5"})),
    "introduced-missing": _entry(_range({"fixed": "0.5"})),
    "introduced-number": _entry(_range({"introduced": 0})),
    "introduced-not-a-version": _entry(_range({"introduced": "banana"})),
    "fixed-number": _entry(_range(START, {"fixed": 2})),
    "fixed-empty": _entry(_range(START, {"fixed": ""})),
    "fixed-null": _entry(_range(START, {"fixed": None})),
    "last-affected": _entry(LAST),
    "last-affected-malformed": _entry(_range(START, {"last_affected": 1})),
    "last-affected-with-older-fix": _entry(
        _range(START, {"fixed": "0.5"}, {"introduced": "0.8"}, {"last_affected": "1.0"})
    ),
    "limit": _entry(_range(START, {"limit": "2.0"})),
}
each_unproven = pytest.mark.parametrize("entry", UNPROVEN.values(), ids=UNPROVEN)


@each_unproven
def test_without_proof_it_is_unknown(entry: JsonObject) -> None:
    assert _available(_record(entry)) is None


@each_unproven
def test_a_readable_entry_does_not_prove_it_for_an_unproven_one(entry: JsonObject) -> None:
    assert _available(_record(_entry(OLD_FIX), entry)) is None
    assert _available(_record(entry, _entry(OLD_FIX))) is None


@each_unproven
def test_a_newer_fix_in_another_entry_stays_true(entry: JsonObject) -> None:
    for record in (_record(_entry(NEW_FIX), entry), _record(entry, _entry(NEW_FIX))):
        assert _available(record) is True
        assert extract(record, PYPI, "pkg", "1.0").recommended_fix == "2.0"


@pytest.mark.parametrize("bad", [GIT, "nope", {"type": "ECOSYSTEM"}, _range(START, 7), LAST])
def test_good_and_bad_range_in_one_entry(bad: Json) -> None:
    for ranges in ((OLD_FIX, bad), (bad, OLD_FIX)):
        assert _available(_record(_entry(*ranges))) is None
    for ranges in ((NEW_FIX, bad), (bad, NEW_FIX)):
        assert _available(_record(_entry(*ranges))) is True


def test_newer_fix_next_to_last_affected_or_a_bad_event_in_one_range() -> None:
    for extra in ({"last_affected": "0.5"}, {"limit": "3.0"}, {"fixed": 3}, 7):
        assert _available(_record(_entry(_range(START, extra, {"fixed": "2.0"})))) is True


LAST_KNOWN = "last_known_affected_version_range"


@pytest.mark.parametrize("value", ["<= 1.2.3", "", "nope", None, 7, [], {}], ids=repr)
@pytest.mark.parametrize(
    "ranges",
    [
        (_range(START),),
        (OLD_FIX,),
        (_range(START, {"fixed": "0.5"}, {"introduced": "0.8"}),),
        (OLD_FIX, _range({"introduced": "0.8"})),
    ],
    ids=["no-fix-listed", "older-fix", "reopened-range", "reopened-in-a-second-range"],
)
def test_last_known_affected_range_never_proves_no_fix(
    ranges: tuple[Json, ...], value: Json
) -> None:
    entry = _entry(*ranges)
    assert _available(_record(entry)) is False
    bounded = entry | {"database_specific": {LAST_KNOWN: value, "source": "x"}}
    assert _available(_record(bounded)) is None
    assert _available(_record(_entry(OLD_FIX), bounded)) is None  # one entry is enough
    assert _available(_record(_entry(NEW_FIX), bounded)) is True


def test_newer_fix_next_to_a_last_known_affected_range_stays_true() -> None:
    entry = _entry(NEW_FIX) | {"database_specific": {LAST_KNOWN: "<= 1.9"}}
    assert _available(_record(entry)) is True


@pytest.mark.parametrize("specific", [None, "x", [LAST_KNOWN], {}, {"source": "x"}], ids=repr)
def test_other_database_fields_of_an_entry_do_not_matter(specific: Json) -> None:
    assert _available(_record(_entry(OLD_FIX) | {"database_specific": specific})) is False


def test_last_known_affected_range_of_another_package_does_not_matter() -> None:
    other = _entry(OLD_FIX, name="other") | {"database_specific": {LAST_KNOWN: "<= 1.2.3"}}
    assert _available(_record(_entry(OLD_FIX), other)) is False


def test_npm_ranges() -> None:
    """The start "0" isn't a semver version, but it is how OSV writes "from the beginning"."""
    readable = _record(_entry(_range(START, {"fixed": "0.5.0"}, kind="SEMVER"), ecosystem=NPM))
    assert extract(readable, NPM, "pkg", "1.0.0").fix_available is False
    last = _range(START, {"last_affected": "1.0.0"}, kind="SEMVER")
    info = extract(_record(_entry(last, ecosystem=NPM)), NPM, "pkg", "1.0.0")
    assert info == FixInfo((), ("1.0.0",), None, None)


def test_installed_version_that_cannot_be_compared() -> None:
    """With no fixed version there is nothing to compare: only the ranges matter."""
    assert _available(_record(_entry(_range(START))), "banana") is False
    assert _available(_record(_entry(LAST)), "banana") is None


# ------------------------------------------------------------------ alias groups

TRUE, FALSE, UNKNOWN = _entry(NEW_FIX), _entry(OLD_FIX), _entry(LAST)


@pytest.mark.parametrize(
    ("entries", "expected"),
    [
        ((TRUE, FALSE, UNKNOWN), True),
        ((TRUE, UNKNOWN), True),
        ((TRUE, FALSE), True),
        ((FALSE, UNKNOWN), None),
        ((UNKNOWN, UNKNOWN), None),
        ((FALSE, FALSE), False),
    ],
    ids=["true-false-null", "true-null", "true-false", "false-null", "all-null", "all-false"],
)
def test_alias_groups(entries: tuple[JsonObject, ...], expected: bool | None) -> None:
    candidates = [
        candidate_from_record(
            f"X-{i}", _record(entry, vuln_id=f"X-{i}", aliases=("CVE-1",)), PYPI, "pkg", "1.0"
        )
        for i, entry in enumerate(entries)
    ]
    for ordered in (candidates, candidates[::-1]):
        [finding] = dedupe_by_alias(ordered, PYPI, "pkg", "1.0")
        assert finding.fix.fix_available is expected
        assert finding.fix.recommended_fix == ("2.0" if expected else None)


def test_alias_group_with_unavailable_details() -> None:
    proven = candidate_from_record("X", _record(FALSE, aliases=("Y",)), PYPI, "pkg", "1.0")
    [finding] = dedupe_by_alias([proven, candidate_unavailable("Y")], PYPI, "pkg", "1.0")
    assert finding.fix.fix_available is None
