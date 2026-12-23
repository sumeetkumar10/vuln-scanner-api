"""PyPI versions that are equal under PEP 440 are one dependency (F9)."""

import pytest

from app.core.errors import ManifestParseError
from app.parsers.base import Ecosystem, ParsedDependency, dedupe
from app.parsers.registry import default_registry


def _dep(
    version: str, *, ecosystem: Ecosystem = Ecosystem.PYPI, is_dev: bool = False
) -> ParsedDependency:
    return ParsedDependency.pinned(
        name="a",
        normalized_name="a",
        ecosystem=ecosystem,
        version=version,
        raw_spec=f"a=={version}",
        is_dev=is_dev,
    )


def _versions(*versions: str, ecosystem: Ecosystem = Ecosystem.PYPI) -> list[str | None]:
    return [d.version for d in dedupe([_dep(v, ecosystem=ecosystem) for v in versions])]


@pytest.mark.parametrize(
    "versions",
    [
        ("1", "1.0", "1.0.0", "v1"),
        ("v1", "1.0.0", "1"),
        ("1.0a1", "1.0.alpha-1", "1a01"),
        ("1.0.post1", "1.0-1"),
        ("0!1.0", "1"),
        ("1.0+cu118", "1+CU118"),
        ("1.0+a.b", "1.0+a-b", "1.0+a_b"),
    ],
)
def test_equal_versions_are_merged_and_the_first_spelling_is_kept(
    versions: tuple[str, ...],
) -> None:
    assert _versions(*versions) == [versions[0]]


@pytest.mark.parametrize(
    "versions",
    [
        ("1.0+cu118", "1.0+cpu"),
        ("1.0+cu118", "1.0"),
        ("1.0", "1.0+cu118", "1.0+cpu"),
        ("1.0", "1.0.1"),
        ("1.0", "1!1.0"),
        ("1.0", "1.0a1", "1.0.post1", "1.0.dev1"),
    ],
)
def test_different_versions_are_kept_apart(versions: tuple[str, ...]) -> None:
    assert _versions(*versions) == list(versions)


def test_versions_outside_pep440_are_compared_as_exact_text() -> None:
    assert _versions("banana", "Banana", "banana", "banana.0", "1.0") == [
        "banana",
        "Banana",
        "banana.0",
        "1.0",
    ]


def test_npm_versions_are_compared_as_exact_text() -> None:
    versions = ("1.0.0", "1.0.0+build.1", "1.0.0+BUILD.1", "1.0.0-a.1", "1.0.0-a1")
    assert _versions(*versions, *versions, ecosystem=Ecosystem.NPM) == list(versions)


@pytest.mark.parametrize("flags", [(True, False), (False, True), (True, True, False)])
def test_runtime_wins_across_spellings(flags: tuple[bool, ...]) -> None:
    spellings = ("1", "1.0", "1.0.0")
    deps = [_dep(v, is_dev=dev) for v, dev in zip(spellings, flags, strict=False)]
    [result] = dedupe(deps)
    assert (result.version, result.raw_spec, result.is_dev) == ("1", "a==1", False)


def test_200_spellings_of_one_version_are_one_dependency() -> None:
    # 200 zeros still fit in the 255 characters allowed for a version.
    text = "".join(f"many==1{'.0' * i}\n" for i in range(100))
    text += "".join(f"many==v1{'.0' * i}\n" for i in range(100))
    [dep] = default_registry.parse(text.encode(), filename="requirements.txt").dependencies
    assert (dep.version, dep.raw_spec) == ("1", "many==1")


def test_local_versions_of_one_package_all_stay() -> None:
    text = "".join(f"many==1+b{i}\n" for i in range(300))
    parsed = default_registry.parse(text.encode(), filename="requirements.txt")
    assert [d.version for d in parsed.dependencies] == [f"1+b{i}" for i in range(300)]


def test_version_with_too_many_digits_is_still_422() -> None:
    # int() refuses it with a plain ValueError while the versions are compared.
    with pytest.raises(ManifestParseError, match="longer than 255 characters"):
        default_registry.parse(b"a==" + b"9" * 5_000, filename="requirements.txt")
