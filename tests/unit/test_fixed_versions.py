import logging

import pytest

from app.core.types import JsonObject
from app.parsers.base import Ecosystem
from app.services.fixed_versions import (
    FixInfo,
    extract,
    highest_version,
    is_major_upgrade,
    merge,
    unavailable,
)
from tests.osv_fixtures import load_synthetic, load_vuln

PYPI = Ecosystem.PYPI
NPM = Ecosystem.NPM


# ------------------------------------------------------------- real records


def test_minimist_two_entries_and_recommended_fix() -> None:
    info = extract(load_vuln("GHSA-xvch-5gv4-984h"), NPM, "minimist", "1.2.5")
    assert info == FixInfo(
        fixed=("0.2.4", "1.2.6"),
        last_affected=(),
        recommended_fix="1.2.6",
        fix_available=True,
    )


def test_installed_above_all_fixes() -> None:
    info = extract(load_vuln("GHSA-xvch-5gv4-984h"), NPM, "minimist", "1.3.0")
    assert info.fixed == ("0.2.4", "1.2.6")  # full list is still reported
    assert (info.recommended_fix, info.fix_available) == (None, False)


def test_installed_equal_to_highest_fix_is_not_a_fix() -> None:
    info = extract(load_vuln("GHSA-xvch-5gv4-984h"), NPM, "minimist", "1.2.6")
    assert (info.recommended_fix, info.fix_available) == (None, False)


def test_unparseable_installed_version(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        info = extract(load_vuln("GHSA-xvch-5gv4-984h"), NPM, "minimist", "not-semver")
    assert info.fixed == ("0.2.4", "1.2.6")
    assert info.recommended_fix is None
    assert info.fix_available is None  # unknown, not "no fix"
    assert info.warning == (
        "GHSA-xvch-5gv4-984h: installed npm version 'not-semver' of minimist "
        "can't be compared with the fixed versions; fix availability unknown"
    )
    assert info.warning in caplog.text


def test_unparseable_installed_version_after_last_affected_is_unknown() -> None:
    info = extract(load_vuln("GHSA-29mw-wpgm-hmr9"), NPM, "lodash.trim", "not-semver")
    assert info == FixInfo((), ("4.5.1",), None, None)  # nothing to compare: no warning


def test_unavailable_details_are_unknown() -> None:
    assert unavailable() == FixInfo((), (), None, None, None)


def test_lodash_trim_with_only_last_affected_is_unknown() -> None:
    # Versions after 4.5.1 may be safe, so "no fix" would mislead (F16).
    info = extract(load_vuln("GHSA-29mw-wpgm-hmr9"), NPM, "lodash.trim", "4.5.1")
    assert info == FixInfo(
        fixed=(), last_affected=("4.5.1",), recommended_fix=None, fix_available=None
    )


def test_lodash_ignores_other_packages_and_ecosystems() -> None:
    # The record also lists lodash-es, lodash.trim and RubyGems lodash-rails.
    info = extract(load_vuln("GHSA-29mw-wpgm-hmr9"), NPM, "lodash", "4.17.20")
    assert info == FixInfo(
        fixed=("4.17.21",), last_affected=(), recommended_fix="4.17.21", fix_available=True
    )


def test_pypi_record() -> None:
    info = extract(load_vuln("GHSA-9hjg-9r4m-mvj7"), PYPI, "requests", "2.31.0")
    assert (info.fixed, info.recommended_fix) == (("2.32.4",), "2.32.4")


def test_package_not_in_record() -> None:
    # No affected[] entry names the package: no proof of "no fix", so unknown + warning.
    info = extract(load_vuln("GHSA-9hjg-9r4m-mvj7"), PYPI, "flask", "1.0")
    assert info == FixInfo(
        (),
        (),
        None,
        None,
        "GHSA-9hjg-9r4m-mvj7: no affected[] entry for PyPI package flask; fix availability unknown",
    )


# -------------------------------------------------------- synthetic records


_FIX_PKG_WARNING = (
    "SYNTH-FIX-RANGES: fixed version(s) 'not a version!' of fix-pkg can't be compared"
)


def test_pypi_sorting_dedupe_git_and_unparseable() -> None:
    info = extract(load_synthetic("SYNTH-FIX-RANGES"), PYPI, "fix-pkg", "1.9.5")
    assert info == FixInfo(
        # Semantic order; duplicate 1.9.0 merged across entries; GIT hash excluded;
        # the non-version kept and sorted last.
        fixed=("1.9.0", "1.10.0rc1", "1.10.0", "2.0.0rc1", "not a version!"),
        last_affected=("0.5.0",),
        # Stable 1.10.0 preferred over the smaller pre-release 1.10.0rc1.
        recommended_fix="1.10.0",
        fix_available=True,
        warning=f"{_FIX_PKG_WARNING} with installed '1.9.5'",
    )


def test_pypi_prerelease_only_when_no_stable_fix_is_newer() -> None:
    info = extract(load_synthetic("SYNTH-FIX-RANGES"), PYPI, "fix-pkg", "1.10.0")
    assert (info.recommended_fix, info.fix_available) == ("2.0.0rc1", True)


def test_pypi_prerelease_installed_takes_smallest_newer() -> None:
    info = extract(load_synthetic("SYNTH-FIX-RANGES"), PYPI, "fix-pkg", "1.10.0rc0")
    assert info.recommended_fix == "1.10.0rc1"


def test_unparseable_fixed_version_makes_availability_unknown() -> None:
    # Above every comparable fix, but "not a version!" can't be ruled out.
    info = extract(load_synthetic("SYNTH-FIX-RANGES"), PYPI, "fix-pkg", "3.0")
    assert (info.recommended_fix, info.fix_available) == (None, None)
    assert info.warning == f"{_FIX_PKG_WARNING} with installed '3.0'"


def test_npm_stable_fix_preferred_over_smaller_prerelease() -> None:
    info = extract(load_synthetic("SYNTH-FIX-RANGES"), NPM, "fix-pkg", "1.5.0")
    assert info.fixed == ("1.2.0", "1.10.0-beta.1", "1.10.0")
    assert (info.recommended_fix, info.fix_available, info.warning) == ("1.10.0", True, None)


def test_npm_prerelease_installed_takes_smallest_newer() -> None:
    info = extract(load_synthetic("SYNTH-FIX-RANGES"), NPM, "fix-pkg", "1.10.0-alpha.0")
    assert info.recommended_fix == "1.10.0-beta.1"


def test_npm_prerelease_when_no_stable_fix_is_newer() -> None:
    record: JsonObject = {
        "id": "TEST-1",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "pkg"},
                "ranges": [
                    {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0-rc.1"}]}
                ],
            }
        ],
    }
    assert extract(record, NPM, "pkg", "1.0.0").recommended_fix == "2.0.0-rc.1"


def test_npm_name_is_case_sensitive() -> None:
    info = extract(load_synthetic("SYNTH-FIX-RANGES"), NPM, "Fix-Pkg", "1.5.0")
    # No entry matches the wrong-case name: no versions, and fix availability unknown.
    assert info == FixInfo(
        (),
        (),
        None,
        None,
        "SYNTH-FIX-RANGES: no affected[] entry for npm package Fix-Pkg; fix availability unknown",
    )


@pytest.mark.parametrize(
    "affected",
    [
        [{"package": {"ecosystem": "PyPI", "name": "pkg"}, "ranges": "nope"}],
        [{"package": {"ecosystem": "PyPI", "name": "pkg"}, "ranges": [1, {"events": 2}]}],
        [
            {
                "package": {"ecosystem": "PyPI", "name": "pkg"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": 3}, {"fixed": ""}, 7]}],
            }
        ],
    ],
)
def test_malformed_shapes_never_raise_and_are_unknown(affected: object) -> None:
    record: JsonObject = {"id": "TEST-1", "affected": affected}
    assert extract(record, PYPI, "pkg", "1.0") == FixInfo((), (), None, None)


def test_malformed_affected_list_never_raises_and_is_unknown() -> None:
    # `affected` isn't a list, so no entry matches: fix availability unknown.
    record: JsonObject = {"id": "TEST-1", "affected": "nope"}
    assert extract(record, PYPI, "pkg", "1.0") == FixInfo(
        (),
        (),
        None,
        None,
        "TEST-1: no affected[] entry for PyPI package pkg; fix availability unknown",
    )


# ------------------------------------------------------------- merge (alias groups)


def _fix(fixed: tuple[str, ...], available: bool | None, rec: str | None = None) -> FixInfo:
    return FixInfo(fixed=fixed, last_affected=(), recommended_fix=rec, fix_available=available)


def test_merge_single_member_is_unchanged() -> None:
    info = _fix(("2.0",), True, "2.0")
    assert merge([info], PYPI, "pkg", "1.0", "GHSA-a") is info


def test_merge_ghsa_without_fix_and_pysec_with_fix() -> None:
    ghsa = _fix((), False)  # the GHSA copy lists no fixed version
    pysec = _fix(("2.0",), True, "2.0")
    merged = merge([ghsa, pysec], PYPI, "pkg", "1.0", "GHSA-a")
    assert merged == FixInfo(("2.0",), (), "2.0", True)


def test_merge_unions_and_recomputes_recommended_fix() -> None:
    # Each member recommends its own fix; over the union the smallest newer stable wins.
    a = FixInfo(("1.5", "3.0"), ("0.9",), "1.5", True)
    b = FixInfo(("1.2", "1.3rc1"), ("0.9", "1.1"), "1.2", True)
    merged = merge([a, b], PYPI, "pkg", "1.1.5", "GHSA-a")
    assert merged.fixed == ("1.2", "1.3rc1", "1.5", "3.0")
    assert merged.last_affected == ("0.9", "1.1")
    assert (merged.recommended_fix, merged.fix_available) == ("1.2", True)


def test_merge_all_false_is_false() -> None:
    merged = merge([_fix(("1.0",), False), _fix((), False)], PYPI, "pkg", "2.0", "GHSA-a")
    assert (merged.recommended_fix, merged.fix_available) == (None, False)
    assert merged.fixed == ("1.0",)


def test_merge_false_and_unknown_is_unknown() -> None:
    # e.g. one member's details were unavailable (404): "no fix" isn't proven.
    merged = merge([_fix(("1.0",), False), unavailable()], PYPI, "pkg", "2.0", "GHSA-a")
    assert (merged.recommended_fix, merged.fix_available) == (None, None)


def test_merge_true_wins_over_unknown() -> None:
    merged = merge([unavailable(), _fix(("3.0",), True, "3.0")], PYPI, "pkg", "2.0", "GHSA-a")
    assert (merged.recommended_fix, merged.fix_available) == ("3.0", True)


def test_merge_warning_comes_from_union_and_kept_id(caplog: pytest.LogCaptureFixture) -> None:
    merged = merge(
        [_fix(("not-a-version",), None), _fix((), False)], PYPI, "pkg", "1.0", "GHSA-kept"
    )
    assert merged.fix_available is None
    assert merged.warning is not None
    assert merged.warning.startswith("GHSA-kept: ")
    assert "not-a-version" in merged.warning


def test_merge_needs_members() -> None:
    with pytest.raises(ValueError, match="at least one"):
        merge([], PYPI, "pkg", "1.0", "GHSA-a")


# ------------------------------------------------------------- major upgrade


@pytest.mark.parametrize(
    ("ecosystem", "installed", "target", "expected"),
    [
        (PYPI, "3.2.0", "4.2.26", True),
        (PYPI, "3.2.0", "3.2.13", False),
        (PYPI, "2.31.0", "2.32.4", False),
        (PYPI, "5.3.1", "5.4", False),
        (PYPI, "1.0", "1!0.5", True),  # a new epoch is a bigger jump than any major
        (PYPI, "3.2.0", "4.0.0rc1", True),
        (NPM, "4.17.20", "4.17.21", False),
        (NPM, "1.2.5", "2.0.0", True),
        # npm 0.x follows the caret rule: the first non-zero component is the breaking one
        # (step 7; previously only the major component counted).
        (NPM, "0.1.0", "0.2.0", True),
        (NPM, "0.1.0", "0.1.5", False),
        (NPM, "0.9.3", "1.0.0", True),
        (NPM, "0.0.3", "0.0.4", True),
        (NPM, "0.0.3", "0.1.0", True),
        (NPM, "1.2.0", "1.9.0", False),
        (NPM, "1.2.0", "2.0.0-rc.1", True),  # a pre-release of the next major counts
        (PYPI, "0.1.0", "0.2.0", False),  # PyPI unchanged: epoch + first release number
        (PYPI, "foo-bar", "2.0", None),  # installed can't be parsed
        (NPM, "1.0.0", "not-semver", None),  # target can't be parsed
        (PYPI, "1.0", None, None),  # no recommended fix
        (PYPI, None, "2.0", None),  # unpinned
    ],
)
def test_is_major_upgrade(
    ecosystem: Ecosystem, installed: str | None, target: str | None, expected: bool | None
) -> None:
    assert is_major_upgrade(ecosystem, installed, target) is expected


@pytest.mark.parametrize(
    ("ecosystem", "versions", "expected"),
    [
        (PYPI, ["1.9", "1.10", "1.2"], "1.10"),  # numeric, not string, ordering
        (PYPI, ["2.0", "2.0rc1"], "2.0"),
        (NPM, ["1.9.0", "1.10.0"], "1.10.0"),
        (NPM, ["2.0.0-rc.1", "1.99.0"], "2.0.0-rc.1"),
        (NPM, ["1.0.0", "not-semver"], "1.0.0"),  # unparseable ignored
        (NPM, ["not-semver"], None),
        (PYPI, [], None),
    ],
)
def test_highest_version(ecosystem: Ecosystem, versions: list[str], expected: str | None) -> None:
    assert highest_version(ecosystem, versions) == expected


# ------------------------------------------------------------------ hostile values (F15a)

HUGE = "9" * 5_000


@pytest.mark.parametrize(
    ("ecosystem", "huge"),
    [
        (Ecosystem.PYPI, HUGE),
        (Ecosystem.PYPI, f"1.0+{HUGE}"),
        (Ecosystem.PYPI, f"{HUGE}!1.0"),
        (Ecosystem.NPM, f"{HUGE}.0.0"),
        (Ecosystem.NPM, f"1.0.0-{HUGE}"),
    ],
    ids=["pypi", "pypi-local", "pypi-epoch", "npm", "npm-prerelease"],
)
def test_version_with_5000_digits_is_not_comparable(ecosystem: Ecosystem, huge: str) -> None:
    def record(*fixed: str) -> JsonObject:
        events = [*({"fixed": version} for version in fixed), {"last_affected": huge}]
        return {
            "id": "X",
            "affected": [
                {
                    "package": {"ecosystem": ecosystem.value, "name": "p"},
                    "ranges": [{"type": "ECOSYSTEM", "events": events}],
                }
            ],
        }

    alone = extract(record(huge), ecosystem, "p", "1.0.0")
    assert (alone.fixed, alone.last_affected) == ((huge,), (huge,))
    assert (alone.recommended_fix, alone.fix_available) == (None, None)
    assert alone.warning is not None
    assert "can't be compared with installed '1.0.0'" in alone.warning
    assert len(alone.warning) < 500

    with_a_real_fix = extract(record(huge, "1.0.1"), ecosystem, "p", "1.0.0")
    assert with_a_real_fix.fixed == ("1.0.1", huge)
    assert (with_a_real_fix.recommended_fix, with_a_real_fix.fix_available) == ("1.0.1", True)

    assert is_major_upgrade(ecosystem, "1.0.0", huge) is None
    assert highest_version(ecosystem, [huge, "1.0.1"]) == "1.0.1"


@pytest.mark.parametrize("range_type", [[], {}, ["ECOSYSTEM"], None, 1])
def test_range_type_that_is_not_text_is_ignored(range_type: object) -> None:
    ranges = [
        {"type": range_type, "events": [{"fixed": "3.0"}]},
        {"type": "ECOSYSTEM", "events": [{"fixed": "2.0"}]},
    ]
    package = {"ecosystem": "PyPI", "name": "p"}
    record: JsonObject = {"id": "X", "affected": [{"package": package, "ranges": ranges}]}
    assert extract(record, Ecosystem.PYPI, "p", "1.0").fixed == ("2.0",)
