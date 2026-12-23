from decimal import Decimal

import pytest

from app.core.types import JsonObject, Severity, SeveritySource
from app.parsers.base import Ecosystem
from app.services.findings import (
    DETAILS_UNAVAILABLE,
    Candidate,
    FindingData,
    candidate_from_record,
    candidate_unavailable,
    collect_warnings,
    dedupe_by_alias,
    summarize,
)
from app.services.fixed_versions import FixInfo
from app.services.severity import SeverityResult
from tests.osv_fixtures import load_vuln

PYPI = Ecosystem.PYPI

REQUESTS_IDS = [
    "GHSA-9hjg-9r4m-mvj7",
    "GHSA-9wx4-h78v-vm56",
    "GHSA-gc5v-m9x4-r6x2",
    "PYSEC-2026-1872",
    "PYSEC-2026-1873",
    "PYSEC-2026-2275",
]


def _requests_candidates() -> list[Candidate]:
    return [
        candidate_from_record(i, load_vuln(i), PYPI, "requests", "2.31.0") for i in REQUESTS_IDS
    ]


def _cand(
    vuln_id: str,
    aliases: tuple[str, ...] = (),
    severity: Severity = Severity.MEDIUM,
    fix: FixInfo | None = None,
) -> Candidate:
    return Candidate(
        vuln_id=vuln_id,
        keys=frozenset({vuln_id, *aliases}),
        summary=f"summary of {vuln_id}",
        severity=SeverityResult(severity, SeveritySource.CVSS),
        fix=fix or FixInfo((), (), None, False),
    )


def _dedupe(candidates: list[Candidate]) -> list[FindingData]:
    return dedupe_by_alias(candidates, PYPI, "pkg", "1.0")


# ------------------------------------------------------------- real records


def test_requests_ghsa_pysec_pairs_counted_once() -> None:
    findings = dedupe_by_alias(_requests_candidates(), PYPI, "requests", "2.31.0")
    assert [(f.vuln_id, f.aliases) for f in findings] == [
        ("GHSA-9hjg-9r4m-mvj7", ("CVE-2024-47081", "PYSEC-2026-1872")),
        ("GHSA-9wx4-h78v-vm56", ("CVE-2024-35195", "PYSEC-2026-1873")),
        ("GHSA-gc5v-m9x4-r6x2", ("CVE-2026-25645", "PYSEC-2026-2275")),
    ]
    first = findings[0]
    assert first.severity.score == Decimal("5.3")
    assert (first.fix.fixed, first.fix.recommended_fix, first.fix.fix_available) == (
        ("2.32.4",),
        "2.32.4",
        True,
    )


def test_order_of_candidates_does_not_change_result() -> None:
    forward = dedupe_by_alias(_requests_candidates(), PYPI, "requests", "2.31.0")
    backward = dedupe_by_alias(_requests_candidates()[::-1], PYPI, "requests", "2.31.0")
    assert forward == backward


# ------------------------------------------------------------- grouping


def test_transitive_aliases_form_one_group() -> None:
    # A~B through "X", B~C through "Y"; A and C share nothing directly.
    findings = _dedupe([_cand("OSV-A", ("X",)), _cand("OSV-C", ("Y",)), _cand("OSV-B", ("X", "Y"))])
    assert [(f.vuln_id, f.aliases) for f in findings] == [("OSV-A", ("OSV-B", "OSV-C", "X", "Y"))]


def test_unrelated_ids_stay_separate_and_sort_worst_first() -> None:
    findings = _dedupe(
        [_cand("OSV-1", severity=Severity.LOW), _cand("OSV-2", severity=Severity.HIGH)]
    )
    assert [f.vuln_id for f in findings] == ["OSV-2", "OSV-1"]


@pytest.mark.parametrize(
    ("candidates", "kept"),
    [
        # highest severity beats the GHSA preference
        ([_cand("GHSA-a", ("P",)), _cand("PYSEC-a", ("P",), Severity.HIGH)], "PYSEC-a"),
        # same severity: GHSA, then PYSEC, then anything else
        ([_cand("PYSEC-a", ("P",)), _cand("GHSA-z", ("P",))], "GHSA-z"),
        ([_cand("OSV-a", ("P",)), _cand("PYSEC-z", ("P",))], "PYSEC-z"),
        # same severity and source: lowest id
        ([_cand("GHSA-b", ("P",)), _cand("GHSA-a", ("P",))], "GHSA-a"),
    ],
)
def test_kept_finding_tie_breaks(candidates: list[Candidate], kept: str) -> None:
    (finding,) = _dedupe(candidates)
    assert finding.vuln_id == kept


# ------------------------------------------------------------- 404 details


def test_unavailable_candidate_is_unknown() -> None:
    (finding,) = _dedupe([candidate_unavailable("GHSA-gone")])
    assert finding.summary == DETAILS_UNAVAILABLE
    assert finding.severity == SeverityResult(Severity.UNKNOWN, SeveritySource.UNAVAILABLE)
    assert finding.fix == FixInfo((), (), None, None)
    assert finding.aliases == ()


def test_unavailable_id_listed_as_alias_joins_scored_group() -> None:
    scored = _cand("PYSEC-x", ("GHSA-gone",), fix=FixInfo(("2.0",), (), "2.0", True))
    (finding,) = _dedupe([candidate_unavailable("GHSA-gone"), scored])
    assert finding.vuln_id == "PYSEC-x"  # scored beats UNKNOWN even though GHSA is preferred
    assert finding.aliases == ("GHSA-gone",)
    assert finding.fix.fix_available is True


def test_unavailable_member_makes_no_fix_unknown() -> None:
    scored = _cand("PYSEC-x", ("GHSA-gone",), fix=FixInfo(("0.5",), (), None, False))
    (finding,) = _dedupe([candidate_unavailable("GHSA-gone"), scored])
    assert (finding.fix.fix_available, finding.fix.fixed) == (None, ("0.5",))


# ------------------------------------------------------------- fix merging


def _record(vuln_id: str, aliases: list[str], events: list[dict[str, str]]) -> JsonObject:
    """Minimal OSV-shaped record (inline test data, not a fixture file)."""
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


def test_ghsa_without_fix_and_pysec_with_fix_merge() -> None:
    ghsa = _record("GHSA-aaaa-bbbb-cccc", ["CVE-2026-1"], [])
    pysec = _record("PYSEC-2026-1", ["CVE-2026-1", "GHSA-aaaa-bbbb-cccc"], [{"fixed": "2.0"}])
    alone = candidate_from_record("GHSA-aaaa-bbbb-cccc", ghsa, PYPI, "pkg", "1.0")
    assert alone.fix.fix_available is False  # on its own, the GHSA copy says "no fix"

    candidates = [alone, candidate_from_record("PYSEC-2026-1", pysec, PYPI, "pkg", "1.0")]
    (finding,) = dedupe_by_alias(candidates, PYPI, "pkg", "1.0")
    assert finding.vuln_id == "GHSA-aaaa-bbbb-cccc"
    assert finding.aliases == ("CVE-2026-1", "PYSEC-2026-1")
    assert finding.fix == FixInfo(("2.0",), (), "2.0", True)


# ------------------------------------------------------------- no matching affected[]


def test_no_matching_affected_entry_makes_fix_unknown_with_warning() -> None:
    record = load_vuln("GHSA-9hjg-9r4m-mvj7")  # affected[] names only "requests"
    candidate = candidate_from_record("GHSA-9hjg-9r4m-mvj7", record, PYPI, "flask", "1.0")
    warning = (
        "GHSA-9hjg-9r4m-mvj7: no affected[] entry for PyPI package flask; fix availability unknown"
    )
    assert candidate.fix == FixInfo((), (), None, None, warning)
    assert candidate.severity.severity is Severity.MEDIUM  # top-level CVSS still used
    (finding,) = dedupe_by_alias([candidate], PYPI, "flask", "1.0")
    assert finding.warnings == (warning,)


def test_member_warning_survives_merge() -> None:
    """One copy has no entry for the package; its warning is kept on the group's finding."""
    no_entry = _cand("PYSEC-x", ("P",), fix=FixInfo((), (), None, None, "PYSEC-x: no entry"))
    fixed = _cand("GHSA-x", ("P",), fix=FixInfo(("2.0",), (), "2.0", True))
    (finding,) = _dedupe([no_entry, fixed])
    assert finding.vuln_id == "GHSA-x"
    assert (finding.fix.fix_available, finding.fix.recommended_fix) == (True, "2.0")
    assert finding.warnings == ("PYSEC-x: no entry",)


@pytest.mark.parametrize(
    ("record", "summary"),
    [
        ({"id": "X", "summary": "  short  "}, "short"),
        ({"id": "X", "details": "first line\nsecond"}, "first line"),
        ({"id": "X", "summary": 3}, "(no summary)"),
        ({"id": "X", "summary": "a" * 400}, "a" * 299 + "…"),
    ],
)
def test_summary_text(record: JsonObject, summary: str) -> None:
    assert candidate_from_record("X", record, PYPI, "pkg", "1.0").summary == summary


# ------------------------------------------------------------- summary, warnings


def _finding(sev: Severity, warnings: tuple[str, ...] = ()) -> FindingData:
    return FindingData(
        vuln_id=f"ID-{sev}",
        aliases=(),
        summary="s",
        severity=SeverityResult(sev, SeveritySource.CVSS),
        fix=FixInfo((), (), None, False),
        warnings=warnings,
    )


def test_summarize_counts_every_severity_including_none() -> None:
    counts = summarize(
        total_packages=5,
        unverifiable_packages=2,
        findings_per_package=[
            [_finding(Severity.CRITICAL), _finding(Severity.NONE)],
            [],
            [_finding(Severity.UNKNOWN)],
        ],
    )
    assert (counts.total_packages, counts.vulnerable_packages, counts.unverifiable_packages) == (
        5,
        2,
        2,
    )
    assert counts.by_severity == {
        Severity.CRITICAL: 1,
        Severity.HIGH: 0,
        Severity.MEDIUM: 0,
        Severity.LOW: 0,
        Severity.NONE: 1,
        Severity.UNKNOWN: 1,
    }


def test_collect_warnings_parser_first_deduped_in_order() -> None:
    findings = [_finding(Severity.LOW, ("w1", "w2")), _finding(Severity.LOW, ("w1", "w3"))]
    assert collect_warnings(["parser", "w2"], findings) == ["parser", "w2", "w1", "w3"]


def test_unreadable_advisories_are_always_listed() -> None:
    findings = [_finding(Severity.LOW, ("w1", "w2"))]
    assert collect_warnings(["parser"], findings, ["W"], unreadable=["A", "B"], limit=1) == [
        "parser",
        "ignored withdrawn advisories: W",
        "advisory details could not be read, reported as unknown: A, B",
        "2 more warnings not shown",
    ]


def test_long_list_of_unreadable_advisories_stays_complete() -> None:
    ids = [f"{i:02}{'X' * 253}" for i in range(60)]
    [warning] = collect_warnings([], unreadable=ids)
    assert warning.endswith(" and 10 more")
    assert "49XXX" in warning
