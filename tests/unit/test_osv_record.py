import pytest

from app.parsers.base import Ecosystem
from app.services.osv_record import query_version


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("2.6.0+cu118", "2.6.0"),
        ("2.6.0+CU.118", "2.6.0"),
        ("1!2.0+x", "1!2.0"),
        ("2.0rc1.post2.dev3+abc.1", "2.0rc1.post2.dev3"),
        ("v2.6+cu118", "v2.6"),  # only the local part is dropped, nothing is rewritten
    ],
)
def test_pypi_local_part_is_dropped(version: str, expected: str) -> None:
    assert query_version(Ecosystem.PYPI, version) == expected


@pytest.mark.parametrize(
    "version",
    [
        "2.6.0",
        "1!2.0.post1",
        "foo+bar",  # not PEP 440: `===` accepts any string
        "2.6.0+",
        "2.6.0+a+b",
        "+cu118",
        pytest.param("9" * 5000 + "+x", id="number-too-long-to-parse"),
    ],
)
def test_other_pypi_versions_are_unchanged(version: str) -> None:
    assert query_version(Ecosystem.PYPI, version) == version


@pytest.mark.parametrize("version", ["1.2.3", "1.2.3+build.5", "1.2.3-rc.1+cu118"])
def test_npm_build_metadata_is_unchanged(version: str) -> None:
    assert query_version(Ecosystem.NPM, version) == version
