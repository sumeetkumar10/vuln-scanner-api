import codecs

import pytest

from app.core.errors import ManifestParseError
from app.parsers.base import (
    Ecosystem,
    ParsedDependency,
    PinStatus,
    decode_manifest,
    dedupe,
)

TEXT = "Django==4.2.7\nnaïve==1.0\n"


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(TEXT.encode("utf-8"), id="utf-8"),
        pytest.param(codecs.BOM_UTF8 + TEXT.encode("utf-8"), id="utf-8-bom"),
        pytest.param(codecs.BOM_UTF16_LE + TEXT.encode("utf-16-le"), id="utf-16-le-bom"),
        pytest.param(codecs.BOM_UTF16_BE + TEXT.encode("utf-16-be"), id="utf-16-be-bom"),
    ],
)
def test_decode_manifest_supported_encodings(content: bytes) -> None:
    assert decode_manifest(content) == TEXT


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(TEXT.encode("utf-16-le"), id="utf-16-without-bom"),
        pytest.param(TEXT.encode("latin-1"), id="latin-1"),
        pytest.param(codecs.BOM_UTF16_LE + b"\x00\xd8", id="utf-16-lone-surrogate"),
    ],
)
def test_decode_manifest_rejects_other_encodings(content: bytes) -> None:
    with pytest.raises(ManifestParseError, match="not valid"):
        decode_manifest(content)


def _dep(
    name: str, version: str | None, *, is_dev: bool = False, source: str = "a"
) -> ParsedDependency:
    if version is None:
        return ParsedDependency.unverifiable(
            name=name,
            normalized_name=name.lower(),
            ecosystem=Ecosystem.NPM,
            raw_spec="^1",
            reason="version range ^1",
            is_dev=is_dev,
            source=source,
        )
    return ParsedDependency.pinned(
        name=name,
        normalized_name=name.lower(),
        ecosystem=Ecosystem.NPM,
        version=version,
        raw_spec=version,
        is_dev=is_dev,
        source=source,
    )


def test_invariant_pinned_requires_version() -> None:
    with pytest.raises(ValueError, match="version must be set"):
        ParsedDependency(
            name="a",
            normalized_name="a",
            ecosystem=Ecosystem.NPM,
            version=None,
            raw_spec="1",
            pin_status=PinStatus.PINNED,
        )


def test_invariant_unverifiable_requires_reason() -> None:
    with pytest.raises(ValueError, match="unverifiable_reason"):
        ParsedDependency(
            name="a",
            normalized_name="a",
            ecosystem=Ecosystem.NPM,
            version=None,
            raw_spec="^1",
            pin_status=PinStatus.UNVERIFIABLE,
        )


def test_dedupe_key_matches_db_unique_key() -> None:
    assert _dep("Foo", "1.0.0").dedupe_key == ("foo", "1.0.0")
    assert _dep("Foo", None).dedupe_key == ("foo", None)


def test_dedupe_treats_null_versions_as_equal() -> None:
    # Two unverifiable specs for one package collide on (name, NULL) in the DB key.
    result = dedupe([_dep("a", None, source="first"), _dep("a", None, source="second")])
    assert [d.source for d in result] == ["first"]


def test_dedupe_keeps_distinct_versions_and_pinned_vs_unverifiable() -> None:
    deps = [_dep("a", "1.0.0"), _dep("a", "2.0.0"), _dep("a", None), _dep("b", "1.0.0")]
    assert [d.dedupe_key for d in dedupe(deps)] == [
        ("a", "1.0.0"),
        ("a", "2.0.0"),
        ("a", None),
        ("b", "1.0.0"),
    ]


def test_dedupe_first_occurrence_wins_and_order_is_kept() -> None:
    deps = [_dep("b", "1"), _dep("a", "1", source="x"), _dep("a", "1", source="y")]
    result = dedupe(deps)
    assert [(d.name, d.source) for d in result] == [("b", "a"), ("a", "x")]


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        ((True, False), False),
        ((False, True), False),
        ((True, True), True),
        ((False, False), False),
        ((True, True, False, True), False),
    ],
)
def test_dedupe_runtime_wins_over_dev(flags: tuple[bool, ...], expected: bool) -> None:
    deps = [_dep("a", "1.0.0", is_dev=f, source=str(i)) for i, f in enumerate(flags)]
    [result] = dedupe(deps)
    assert result.is_dev is expected
    assert result.source == "0"  # other fields come from the first occurrence
