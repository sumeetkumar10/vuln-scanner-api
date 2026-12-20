"""Fixed-version extraction for one OSV record and one installed package.

Collects ``fixed`` and ``last_affected`` events from every matching ``affected[]``
entry, from ECOSYSTEM and SEMVER ranges only (GIT ranges hold commit hashes, not
versions). Versions are deduplicated and sorted by ecosystem semantics
(``packaging`` for PyPI, ``semver`` for npm); versions that won't parse are kept
and placed last in string order, never dropped.

``recommended_fix`` is the smallest fixed version above the installed one, preferring
stable releases: a pre-release is recommended only if no stable fix is above the
installed version, or the installed version is itself a pre-release.
"""

import logging
from collections.abc import Iterable
from dataclasses import dataclass

import semver
from packaging.version import InvalidVersion, Version

from app.core.types import JsonObject
from app.parsers.base import Ecosystem
from app.services.osv_record import matching_affected, record_id

logger = logging.getLogger(__name__)

_VERSION_RANGE_TYPES = frozenset({"ECOSYSTEM", "SEMVER"})


@dataclass(frozen=True, slots=True)
class FixInfo:
    fixed: tuple[str, ...]
    last_affected: tuple[str, ...]
    # See the module docstring; None if there is none or the versions can't be compared.
    recommended_fix: str | None
    # True: a newer fixed version exists. False: checked, and no fixed version is above
    # the installed one (or none is listed). None: unknown, because a version can't be
    # compared or the record's details are unavailable. Never claims "no fix" without proof.
    fix_available: bool | None
    # Set when a version can't be parsed; step 6 adds it to the scan's warnings.
    warning: str | None = None


def unavailable() -> FixInfo:
    """Fix info for a finding whose record could not be fetched (404): unknown."""
    return FixInfo(fixed=(), last_affected=(), recommended_fix=None, fix_available=None)


def extract(
    vuln: JsonObject, ecosystem: Ecosystem, normalized_name: str, installed_version: str
) -> FixInfo:
    vuln_id = record_id(vuln)
    fixed: set[str] = set()
    last_affected: set[str] = set()
    for entry in matching_affected(vuln, ecosystem, normalized_name):
        for event in _version_events(entry, vuln_id):
            if isinstance(value := event.get("fixed"), str) and value:
                fixed.add(value)
            if isinstance(value := event.get("last_affected"), str) and value:
                last_affected.add(value)

    sorted_fixed = _sorted_versions(ecosystem, fixed)
    recommended, available, warning = _recommend(
        ecosystem, sorted_fixed, normalized_name, installed_version, vuln_id
    )
    if warning is not None:
        logger.warning("%s", warning)
    return FixInfo(
        fixed=sorted_fixed,
        last_affected=_sorted_versions(ecosystem, last_affected),
        recommended_fix=recommended,
        fix_available=available,
        warning=warning,
    )


def _version_events(entry: JsonObject, vuln_id: str) -> list[JsonObject]:
    ranges = entry.get("ranges")
    if ranges is None:
        return []
    if not isinstance(ranges, list):
        logger.warning("OSV record %s: 'ranges' is not a list", vuln_id)
        return []
    events: list[JsonObject] = []
    for version_range in ranges:
        if not isinstance(version_range, dict):
            continue
        if version_range.get("type") not in _VERSION_RANGE_TYPES:
            continue
        range_events = version_range.get("events")
        if isinstance(range_events, list):
            events.extend(e for e in range_events if isinstance(e, dict))
    return events


def _parse(ecosystem: Ecosystem, version: str) -> Version | semver.Version | None:
    match ecosystem:
        case Ecosystem.PYPI:
            try:
                return Version(version)
            except InvalidVersion:
                return None
        case Ecosystem.NPM:
            try:
                return semver.Version.parse(version)
            except ValueError:
                return None


def _sorted_versions(ecosystem: Ecosystem, versions: Iterable[str]) -> tuple[str, ...]:
    parsed: list[tuple[Version | semver.Version, str]] = []
    unparsed: list[str] = []
    for version in versions:
        key = _parse(ecosystem, version)
        if key is None:
            unparsed.append(version)
        else:
            parsed.append((key, version))
    # Equal keys (e.g. PyPI "1.0" and "1.0.0") fall back to string order: stable output.
    parsed.sort(key=lambda pair: (pair[0], pair[1]))
    return tuple(v for _, v in parsed) + tuple(sorted(unparsed))


def _recommend(
    ecosystem: Ecosystem,
    sorted_fixed: tuple[str, ...],
    name: str,
    installed_version: str,
    vuln_id: str,
) -> tuple[str | None, bool | None, str | None]:
    """Return (recommended_fix, fix_available, warning)."""
    if not sorted_fixed:
        return None, False, None
    installed = _parse(ecosystem, installed_version)
    if installed is None:
        return (
            None,
            None,
            f"{vuln_id}: installed {ecosystem.value} version {installed_version!r} of {name} "
            "can't be compared with the fixed versions; fix availability unknown",
        )

    newer: list[tuple[Version | semver.Version, str]] = []  # ascending
    unparseable: list[str] = []
    for version in sorted_fixed:
        key = _parse(ecosystem, version)
        if key is None:
            unparseable.append(version)
        elif _greater(key, installed):
            newer.append((key, version))

    warning: str | None = None
    if unparseable:
        warning = (
            f"{vuln_id}: fixed version(s) {', '.join(map(repr, unparseable))} of {name} "
            f"can't be compared with installed {installed_version!r}"
        )
    if newer:
        if not _is_prerelease(installed):
            stable = [version for key, version in newer if not _is_prerelease(key)]
            if stable:
                return stable[0], True, warning
        return newer[0][1], True, warning
    # Nothing comparable is newer; an incomparable fix might be.
    return None, (None if unparseable else False), warning


def _greater(a: Version | semver.Version, b: Version | semver.Version) -> bool:
    # Both come from _parse with the same ecosystem, so they are the same type.
    if isinstance(a, Version) and isinstance(b, Version):
        return a > b
    if isinstance(a, semver.Version) and isinstance(b, semver.Version):
        return a > b
    raise TypeError("versions from different ecosystems")


def _is_prerelease(version: Version | semver.Version) -> bool:
    if isinstance(version, Version):
        return version.is_prerelease  # includes dev releases
    return version.prerelease is not None
