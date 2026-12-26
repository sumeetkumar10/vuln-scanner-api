import logging
from decimal import Decimal

import pytest

from app.core.types import JsonObject, Severity, SeveritySource
from app.parsers.base import Ecosystem
from app.services.severity import SeverityResult, score, unavailable
from tests.osv_fixtures import load_synthetic, load_vuln

PYPI = Ecosystem.PYPI
NPM = Ecosystem.NPM


def _cvss(severity: Severity, value: str, vector: str, version: str) -> SeverityResult:
    return SeverityResult(severity, SeveritySource.CVSS, Decimal(value), vector, version)


def _record(severity: list[JsonObject], name: str = "pkg") -> JsonObject:
    return {
        "id": "TEST-1",
        "affected": [{"package": {"ecosystem": "PyPI", "name": name}}],
        "severity": severity,
    }


# ------------------------------------------------------------- real records


def test_v4_preferred_over_v3() -> None:
    result = score(load_vuln("GHSA-462w-v97r-4m45"), PYPI, "jinja2")
    assert result == _cvss(
        Severity.HIGH,
        "7.7",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:H/SI:N/SA:N",
        "4.0",
    )


def test_v4_only() -> None:
    result = score(load_vuln("PYSEC-2026-1471"), PYPI, "jinja2")
    assert (result.severity, result.score, result.version) == (
        Severity.MEDIUM,
        Decimal("5.4"),
        "4.0",
    )


def test_v31_vector() -> None:
    result = score(load_vuln("GHSA-xvch-5gv4-984h"), NPM, "minimist")
    assert (result.severity, result.score, result.version, result.source) == (
        Severity.CRITICAL,
        Decimal("9.8"),
        "3.1",
        SeveritySource.CVSS,
    )


def test_ghsa_and_pysec_pair_score_the_same() -> None:
    ghsa = score(load_vuln("GHSA-9hjg-9r4m-mvj7"), PYPI, "requests")
    pysec = score(load_vuln("PYSEC-2026-1872"), PYPI, "requests")
    assert ghsa == pysec
    assert (ghsa.severity, ghsa.score) == (Severity.MEDIUM, Decimal("5.3"))


def test_no_severity_information_is_unknown() -> None:
    result = score(load_vuln("PYSEC-2019-217"), PYPI, "jinja2")
    assert result == SeverityResult(Severity.UNKNOWN, SeveritySource.NONE)


def test_cvss_preferred_over_ghsa_label() -> None:
    # GHSA-29mw has label MODERATE and a v3 vector; the vector wins.
    result = score(load_vuln("GHSA-29mw-wpgm-hmr9"), NPM, "lodash")
    assert result.source is SeveritySource.CVSS


def test_unavailable() -> None:
    assert unavailable() == SeverityResult(Severity.UNKNOWN, SeveritySource.UNAVAILABLE)


# -------------------------------------------------------- synthetic records


def test_cvss_v2_only() -> None:
    result = score(load_synthetic("SYNTH-CVSS2-ONLY"), PYPI, "legacy-pkg")
    assert result == _cvss(Severity.HIGH, "7.5", "AV:N/AC:L/Au:N/C:P/I:P/A:P", "2.0")


def test_affected_severity_preferred_and_name_normalized() -> None:
    # Entry "Example_Pkg" lists v3 (9.8) first and v4 (7.7) second: v4 wins by version,
    # not by score or position, and beats the top-level v3 and the LOW label.
    result = score(load_synthetic("SYNTH-AFFECTED-SEVERITY"), PYPI, "example-pkg")
    assert (result.severity, result.score, result.version) == (
        Severity.HIGH,
        Decimal("7.7"),
        "4.0",
    )


def test_affected_entry_of_other_ecosystem_ignored() -> None:
    # The npm "example-pkg" entry has its own (low) vector; for npm it is used.
    npm = score(load_synthetic("SYNTH-AFFECTED-SEVERITY"), NPM, "example-pkg")
    assert npm.vector == "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"


def test_package_without_affected_severity_falls_back_to_top_level() -> None:
    result = score(load_synthetic("SYNTH-AFFECTED-SEVERITY"), PYPI, "other-pkg")
    assert (result.severity, result.score, result.vector) == (
        Severity.MEDIUM,
        Decimal("5.3"),
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
    )


def test_several_matching_entries_take_the_highest() -> None:
    result = score(load_synthetic("SYNTH-AFFECTED-SEVERITY"), PYPI, "multi-pkg")
    assert (result.severity, result.score) == (Severity.CRITICAL, Decimal("9.8"))


V4_LOW = "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
V3_LOW = "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"  # 1.6
V3_CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8
V2_LOW = "AV:L/AC:H/Au:M/C:N/I:N/A:P"
V2_HIGH = "AV:N/AC:L/Au:N/C:C/I:C/A:C"
V4_HIGH = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


def _both_places(vectors: list[tuple[str, str]]) -> list[SeverityResult]:
    """The vectors at the top level of a record, and in its ``affected[]`` entry."""
    severity: list[JsonObject] = [{"type": kind, "score": vector} for kind, vector in vectors]
    in_entry = _record([])
    in_entry["affected"][0]["severity"] = severity
    return [score(record, PYPI, "pkg") for record in (_record(severity), in_entry)]


@pytest.mark.parametrize(
    ("kind", "low", "high"),
    [
        ("CVSS_V4", V4_LOW, V4_HIGH),
        ("CVSS_V3", V3_LOW, V3_CRITICAL),
        ("CVSS_V2", V2_LOW, V2_HIGH),
    ],
)
def test_highest_vector_of_a_type_wins_in_any_order(kind: str, low: str, high: str) -> None:
    for vectors in ([low, high], [high, low]):
        for result in _both_places([(kind, vector) for vector in vectors]):
            assert result.vector == high


@pytest.mark.parametrize("broken", ["garbage", "", "CVSS:3.1/AV:N"])
def test_broken_vector_does_not_stop_the_others(broken: str) -> None:
    for vectors in (
        [broken, V3_LOW, V3_CRITICAL],
        [V3_LOW, broken, V3_CRITICAL],
        [V3_CRITICAL, broken],
        [broken, V3_CRITICAL],
    ):
        for result in _both_places([("CVSS_V3", vector) for vector in vectors]):
            assert (result.score, result.vector) == (Decimal("9.8"), V3_CRITICAL)


def test_lower_v4_score_still_wins_over_a_higher_v3_one() -> None:
    v4, v3 = ("CVSS_V4", V4_LOW), ("CVSS_V3", V3_CRITICAL)
    for vectors in ([v4, v3], [v3, v4], [v3, ("CVSS_V4", "garbage"), v4]):
        for result in _both_places(vectors):
            assert (result.severity, result.vector) == (Severity.LOW, V4_LOW)


def test_malformed_vector_falls_through_to_next(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        result = score(load_synthetic("SYNTH-BAD-VECTOR"), PYPI, "bad-v4")
    assert (result.severity, result.score, result.version) == (
        Severity.CRITICAL,
        Decimal("9.8"),
        "3.1",
    )
    assert "unparseable CVSS_V4 vector" in caplog.text
    assert "garbage" not in caplog.text  # the vector itself is not logged


def test_all_vectors_malformed_falls_back_to_label() -> None:
    result = score(load_synthetic("SYNTH-BAD-VECTOR"), PYPI, "all-bad")
    assert result == SeverityResult(Severity.MEDIUM, SeveritySource.ADVISORY_LABEL)


def test_label_only() -> None:
    result = score(load_synthetic("SYNTH-LABEL-ONLY"), PYPI, "label-pkg")
    assert result == SeverityResult(Severity.HIGH, SeveritySource.ADVISORY_LABEL)


# ----------------------------------------------------------- vector-level


@pytest.mark.parametrize(
    ("vector", "value", "severity"),
    [
        ("AV:L/AC:H/Au:N/C:P/I:N/A:N", "1.2", Severity.LOW),
        ("AV:N/AC:M/Au:N/C:N/I:P/A:N", "4.3", Severity.MEDIUM),
        ("AV:N/AC:L/Au:N/C:P/I:P/A:P", "7.5", Severity.HIGH),
        ("AV:N/AC:L/Au:N/C:C/I:C/A:C", "10.0", Severity.HIGH),  # v2 has no "critical"
    ],
)
def test_v2_nvd_bands(vector: str, value: str, severity: Severity) -> None:
    result = score(_record([{"type": "CVSS_V2", "score": vector}]), PYPI, "pkg")
    assert result == _cvss(severity, value, vector, "2.0")


def test_v3_zero_score_is_none() -> None:
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
    result = score(_record([{"type": "CVSS_V3", "score": vector}]), PYPI, "pkg")
    assert result == _cvss(Severity.NONE, "0.0", vector, "3.1")


def test_v30_version_from_prefix() -> None:
    vector = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    result = score(_record([{"type": "CVSS_V3", "score": vector}]), PYPI, "pkg")
    assert (result.version, result.score) == ("3.0", Decimal("9.8"))


@pytest.mark.parametrize("label", ["moderate", " Low ", "CRITICAL"])
def test_label_case_insensitive(label: str) -> None:
    record: JsonObject = {"id": "TEST-1", "database_specific": {"severity": label}}
    assert score(record, PYPI, "pkg").source is SeveritySource.ADVISORY_LABEL


def test_unknown_label_is_unknown() -> None:
    record: JsonObject = {"id": "TEST-1", "database_specific": {"severity": "SEVERE"}}
    assert score(record, PYPI, "pkg") == SeverityResult(Severity.UNKNOWN, SeveritySource.NONE)


@pytest.mark.parametrize(
    "record",
    [
        {"id": "TEST-1", "affected": "nope", "severity": "nope", "database_specific": []},
        {"id": "TEST-1", "affected": [1, {"package": "x"}], "severity": [None, {"type": 3}]},
        {"severity": [{"type": "CVSS_V3", "score": 42}]},
        {},
    ],
)
def test_malformed_record_shapes_never_raise(record: JsonObject) -> None:
    assert score(record, PYPI, "pkg").severity is Severity.UNKNOWN


def test_severity_rank_order() -> None:
    ordered = [Severity.UNKNOWN, Severity.NONE, Severity.LOW, Severity.MEDIUM]
    ordered += [Severity.HIGH, Severity.CRITICAL]
    assert sorted(Severity, key=lambda s: s.rank) == ordered
