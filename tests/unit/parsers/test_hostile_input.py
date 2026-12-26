"""Hostile manifests must raise ManifestParseError, never anything else (F7).

``tests/integration/test_hostile_manifests.py`` checks the same inputs end to end.
"""

import json

import pytest

from app.core.errors import ManifestParseError
from app.parsers import requirements_txt
from app.parsers.base import (
    MAX_NAME_LENGTH,
    MAX_VERSION_LENGTH,
    Ecosystem,
    ParsedDependency,
    ParsedManifest,
)
from app.parsers.npm import load_json_object, try_json_object
from app.parsers.registry import ParserRegistry, default_registry

DEEP_LIST = "[" * 200_000
DEEP_OBJECT = '{"a":' * 200_000 + "1" + "}" * 200_000
HUGE_INT = '{"a": ' + "1" * 5_000 + "}"


@pytest.mark.parametrize("text", [DEEP_LIST, DEEP_OBJECT, HUGE_INT], ids=["list", "object", "int"])
def test_json_that_python_cannot_load(text: str) -> None:
    with pytest.raises(ManifestParseError, match=r"nested too deeply|number that is too long"):
        load_json_object(text, "package.json")
    with pytest.raises(ManifestParseError, match=r"nested too deeply|number that is too long"):
        try_json_object(text)


def test_sniffing_still_ignores_text_that_is_not_json() -> None:
    assert try_json_object("not json") is None
    assert try_json_object("[1]") is None


@pytest.mark.parametrize("error", [RecursionError, ValueError])
def test_unexpected_packaging_errors_become_parse_errors(
    monkeypatch: pytest.MonkeyPatch, error: type[Exception]
) -> None:
    """The installed packaging doesn't raise these for a requirement; other versions might."""

    def fail(_: str) -> None:
        raise error("internal detail")

    monkeypatch.setattr(requirements_txt, "Requirement", fail)
    with pytest.raises(ManifestParseError, match=r"^line 1: invalid requirement 'a==1'$"):
        default_registry.parse(b"a==1", filename="requirements.txt")


@pytest.mark.parametrize("error", [RecursionError, ValueError])
def test_unexpected_marker_errors_become_parse_errors(
    monkeypatch: pytest.MonkeyPatch, error: type[Exception]
) -> None:
    """packaging 26.3 raises a RecursionError for a nested marker, the installed one doesn't."""

    def fail(_: str) -> None:
        raise error("internal detail")

    monkeypatch.setattr(requirements_txt, "Marker", fail)
    with pytest.raises(ManifestParseError, match=r"^line 1: invalid requirement '\. ; a'") as info:
        default_registry.parse(b". ; a", filename="requirements.txt")
    assert "internal detail" not in str(info.value)


@pytest.mark.parametrize("path", [".", "pkgs/foo", "pkgs/foo-1.0.tar.bz2"])
@pytest.mark.parametrize("depth", [500, 1_000, 4_000])
@pytest.mark.parametrize("balanced", [False, True], ids=["open-only", "balanced"])
def test_nested_marker_after_a_path_is_a_parse_error(path: str, depth: int, balanced: bool) -> None:
    marker = "(" * depth + ("os_name == 'a'" + ")" * depth if balanced else "")
    with pytest.raises(ManifestParseError, match=r"^line 1: invalid requirement"):
        default_registry.parse(f"{path} ;{marker}".encode(), filename="requirements.txt")


class _FakeParser:
    """A future format: the checks live in the registry, so it gets them too."""

    format_name: str = "fake"
    ecosystem: Ecosystem = Ecosystem.NPM
    filename_patterns: tuple[str, ...] = ("fake",)

    def __init__(self, dependencies: list[ParsedDependency], warnings: list[str]) -> None:
        self.manifest = ParsedManifest("fake", Ecosystem.NPM, dependencies, warnings)

    def sniff(self, text: str) -> bool:
        return False

    def parse(self, text: str) -> ParsedManifest:
        return self.manifest


def _parse_fake(dependencies: list[ParsedDependency], warnings: list[str]) -> ParsedManifest:
    registry = ParserRegistry()
    registry.register(_FakeParser(dependencies, warnings))
    return registry.parse(b"", filename="fake")


def _dep(
    name: str = "a",
    normalized_name: str = "a",
    version: str | None = "1",
    raw_spec: str = "1",
    reason: str | None = None,
) -> ParsedDependency:
    if version is not None:
        return ParsedDependency.pinned(
            name=name,
            normalized_name=normalized_name,
            ecosystem=Ecosystem.NPM,
            version=version,
            raw_spec=raw_spec,
        )
    return ParsedDependency.unverifiable(
        name=name,
        normalized_name=normalized_name,
        ecosystem=Ecosystem.NPM,
        raw_spec=raw_spec,
        reason=reason or "r",
    )


@pytest.mark.parametrize("code", [0x0000, 0xD800, 0xDFFF], ids=["nul", "high", "low"])
def test_text_that_cannot_be_stored_is_rejected_in_every_field(code: int) -> None:
    bad = f"x{chr(code)}y"
    for dep in (
        _dep(name=bad),
        _dep(normalized_name=bad),
        _dep(version=bad),
        _dep(raw_spec=bad),
        _dep(version=None, reason=bad),
    ):
        with pytest.raises(ManifestParseError, match="NUL character or a lone surrogate"):
            _parse_fake([dep], [])
    with pytest.raises(ManifestParseError, match="NUL character or a lone surrogate"):
        _parse_fake([_dep()], [bad])


def test_name_and_version_limits_are_inclusive() -> None:
    name, version = "n" * MAX_NAME_LENGTH, "v" * MAX_VERSION_LENGTH
    [dep] = _parse_fake([_dep(name=name, normalized_name=name, version=version)], []).dependencies
    assert (dep.name, dep.normalized_name, dep.version) == (name, name, version)
    for long, message in (
        (_dep(name=name + "n"), "package name is longer than 300 characters"),
        (_dep(normalized_name=name + "n"), "package name is longer than 300 characters"),
        (_dep(version=version + "v"), "version is longer than 255 characters"),
    ):
        with pytest.raises(ManifestParseError, match=message):
            _parse_fake([long], [])


def test_other_text_has_no_length_limit() -> None:
    long = "x" * 100_000
    [dep] = _parse_fake([_dep(version=None, raw_spec=long, reason=long)], []).dependencies
    assert (dep.raw_spec, dep.unverifiable_reason) == (long, long)


@pytest.mark.parametrize(
    ("filename", "content"),
    [
        ("requirements.txt", b"a==1 " + b"x" * 100_000),
        ("package.json", json.dumps({"dependencies": {"x" * 100_000: 1}}).encode()),
        ("package-lock.json", json.dumps({"lockfileVersion": "x" * 100_000}).encode()),
        ("package-lock.json", b'{"lockfileVersion": ' + b"1" * 4_000 + b"}"),
        ("package-lock.json", b'{"lockfileVersion": ' + b"[" * 900 + b"]" * 900 + b"}"),
        (
            "package-lock.json",
            json.dumps({"lockfileVersion": 3, "packages": {"x" * 100_000: 1}}).encode(),
        ),
    ],
)
def test_echoed_input_is_short_and_the_message_stays_complete(
    filename: str, content: bytes
) -> None:
    with pytest.raises(ManifestParseError) as excinfo:
        default_registry.parse(content, filename=filename)
    detail = excinfo.value.detail
    assert len(detail) < 700
    assert "invalid" in detail or "must be" in detail or "Regenerate it" in detail
