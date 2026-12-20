import logging

import pytest

from app.core.types import JsonObject
from app.parsers.base import Ecosystem
from app.services.fixed_versions import FixInfo, extract, unavailable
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


def test_unparseable_installed_version_without_fixes_is_no_fix() -> None:
    info = extract(load_vuln("GHSA-29mw-wpgm-hmr9"), NPM, "lodash.trim", "not-semver")
    assert info == FixInfo((), ("4.5.1",), None, False)  # nothing to compare: no warning


def test_unavailable_details_are_unknown() -> None:
    assert unavailable() == FixInfo((), (), None, None, None)


def test_lodash_trim_has_no_fix() -> None:
    info = extract(load_vuln("GHSA-29mw-wpgm-hmr9"), NPM, "lodash.trim", "4.5.1")
    assert info == FixInfo(
        fixed=(), last_affected=("4.5.1",), recommended_fix=None, fix_available=False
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
    info = extract(load_vuln("GHSA-9hjg-9r4m-mvj7"), PYPI, "flask", "1.0")
    assert info == FixInfo((), (), None, False)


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
    assert info == FixInfo((), (), None, False)


@pytest.mark.parametrize(
    "affected",
    [
        "nope",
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
def test_malformed_shapes_never_raise(affected: object) -> None:
    record: JsonObject = {"id": "TEST-1", "affected": affected}
    assert extract(record, PYPI, "pkg", "1.0") == FixInfo((), (), None, False)
