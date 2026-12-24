"""Common types for manifest parsers.

A parser turns the decoded text of one manifest format into a list of
``ParsedDependency``. Only exactly pinned versions are marked ``PINNED``; every
range, tag, URL or missing version is ``UNVERIFIABLE`` with a reason, and its
``version`` is ``None``. Nothing is ever guessed.
"""

import codecs
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Protocol

from packaging.version import Version

from app.core.errors import ManifestParseError, PayloadTooLargeError
from app.core.text import UNSTORABLE, is_storable, shorten

# Limits in characters. Both are in the unique index on scan_dependencies, and PostgreSQL refuses
# an index row over 2704 bytes. With 4-byte characters the largest row is 2252 bytes: 4 * (300 +
# 255), plus 32 for the row header, the scan id and the two text headers. Constants, not settings,
# because a higher value would break the insert.
MAX_NAME_LENGTH = 300  # npm allows 214
MAX_VERSION_LENGTH = 255  # the longest version the semver package accepts; npm allows 256


class Ecosystem(StrEnum):
    """OSV ecosystem names (case matters for the OSV API)."""

    PYPI = "PyPI"
    NPM = "npm"


class PinStatus(StrEnum):
    PINNED = "pinned"
    UNVERIFIABLE = "unverifiable"


@dataclass(frozen=True, slots=True)
class ParsedDependency:
    name: str
    normalized_name: str
    ecosystem: Ecosystem
    version: str | None
    raw_spec: str
    pin_status: PinStatus
    unverifiable_reason: str | None = None
    is_dev: bool = False
    source: str | None = None  # e.g. "line 12" or "node_modules/foo"

    def __post_init__(self) -> None:
        pinned = self.pin_status is PinStatus.PINNED
        if pinned != (self.version is not None):
            raise ValueError("version must be set if and only if the dependency is pinned")
        if pinned == (self.unverifiable_reason is not None):
            raise ValueError("unverifiable_reason must be set if and only if unverifiable")

    @property
    def dedupe_key(self) -> tuple[str, str | None]:
        """Same key as the DB unique constraint (normalized_name, version), NULLs equal."""
        return (self.normalized_name, self.version)

    @classmethod
    def pinned(
        cls,
        *,
        name: str,
        normalized_name: str,
        ecosystem: Ecosystem,
        version: str,
        raw_spec: str,
        is_dev: bool = False,
        source: str | None = None,
    ) -> "ParsedDependency":
        return cls(
            name=name,
            normalized_name=normalized_name,
            ecosystem=ecosystem,
            version=version,
            raw_spec=raw_spec,
            pin_status=PinStatus.PINNED,
            is_dev=is_dev,
            source=source,
        )

    @classmethod
    def unverifiable(
        cls,
        *,
        name: str,
        normalized_name: str,
        ecosystem: Ecosystem,
        raw_spec: str,
        reason: str,
        is_dev: bool = False,
        source: str | None = None,
    ) -> "ParsedDependency":
        return cls(
            name=name,
            normalized_name=normalized_name,
            ecosystem=ecosystem,
            version=None,
            raw_spec=raw_spec,
            pin_status=PinStatus.UNVERIFIABLE,
            unverifiable_reason=reason,
            is_dev=is_dev,
            source=source,
        )


@dataclass(frozen=True, slots=True)
class ParsedManifest:
    format_name: str
    ecosystem: Ecosystem
    dependencies: list[ParsedDependency]
    warnings: list[str] = field(default_factory=list)
    omitted_warnings: int = 0  # over the limit, so only counted


class EntryCounter:
    """Counts what a manifest makes a parser do, before deduplication, and stops it at the limit."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._count = 0

    def add(self, entries: int = 1) -> None:
        self._count += entries
        if self._count > self._limit:
            raise PayloadTooLargeError(
                f"manifest has more than {self._limit} entries, counted before deduplication"
            )


class ManifestParser(Protocol):
    """Interface every manifest format implements.

    Detection is two-stage: ``filename_patterns`` (fnmatch on the lower-cased
    basename) first, then ``sniff`` on the decoded text for uploads whose name
    does not match any parser.

    ``parse`` must stop early on huge input: count entries with ``EntryCounter`` before working on
    them, and collect warnings in a ``WarningList``.
    """

    format_name: str
    ecosystem: Ecosystem
    filename_patterns: tuple[str, ...]

    def sniff(self, text: str) -> bool: ...

    def parse(self, text: str) -> ParsedManifest: ...


def decode_manifest(content: bytes) -> str:
    """Decode upload bytes: UTF-8 (BOM optional), or UTF-16 LE/BE when a BOM is present."""
    if content.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        encoding = "utf-16"  # the codec reads the BOM to pick endianness and strips it
    else:
        encoding = "utf-8-sig"
    try:
        return content.decode(encoding)
    except UnicodeDecodeError as exc:
        raise ManifestParseError(
            f"Manifest is not valid {encoding.upper()} text (byte offset {exc.start}); "
            "upload UTF-8, or UTF-16 with a byte-order mark"
        ) from exc


def check_storable(manifest: ParsedManifest) -> None:
    """Reject text that PostgreSQL can't store. Nothing is cut or cleaned to make it fit."""
    for dep in manifest.dependencies:
        if max(len(dep.name), len(dep.normalized_name)) > MAX_NAME_LENGTH:
            raise ManifestParseError(
                f"{_where(dep.source)}package name is longer than {MAX_NAME_LENGTH} characters"
            )
        if dep.version is not None and len(dep.version) > MAX_VERSION_LENGTH:
            raise version_too_long(dep.source)
        stored = (
            dep.name,
            dep.normalized_name,
            dep.version or "",
            dep.raw_spec,
            dep.unverifiable_reason or "",
        )
        if not all(map(is_storable, stored)):
            raise ManifestParseError(f"{_where(dep.source)}dependency {UNSTORABLE}")
    for warning in manifest.warnings:
        if not is_storable(warning):
            raise ManifestParseError(f"{shorten(warning)}: text {UNSTORABLE}")


def version_too_long(source: str | None) -> ManifestParseError:
    return ManifestParseError(
        f"{_where(source)}version is longer than {MAX_VERSION_LENGTH} characters"
    )


def _where(source: str | None) -> str:
    """The start of an error message. Slow for a long source, so only call it for an error."""
    return f"{shorten(source)}: " if source else ""


def dedupe(dependencies: Iterable[ParsedDependency]) -> list[ParsedDependency]:
    """Collapse dependencies with the same name and version, keeping first-seen order.

    PyPI versions are the same if PEP 440 says so (1, 1.0 and v1). The first occurrence wins and
    keeps its spelling, except ``is_dev``: a package that is a runtime
    dependency anywhere stays a runtime dependency (``is_dev=False``).
    """
    merged: dict[tuple[str, str | Version | None], ParsedDependency] = {}
    for dep in dependencies:
        key = (dep.normalized_name, _comparable_version(dep))
        existing = merged.get(key)
        if existing is None:
            merged[key] = dep
        elif existing.is_dev and not dep.is_dev:
            merged[key] = replace(existing, is_dev=False)
    return list(merged.values())


def _comparable_version(dep: ParsedDependency) -> str | Version | None:
    """A PEP 440 version compares by value, local part included; anything else as exact text."""
    if dep.ecosystem is not Ecosystem.PYPI or dep.version is None:
        return dep.version
    try:
        return Version(dep.version)
    except ValueError:  # InvalidVersion, or a number too long for int()
        return dep.version
