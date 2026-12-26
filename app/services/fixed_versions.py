"""Fixed-version extraction for one OSV record and one installed package.

Collects ``fixed`` and ``last_affected`` events from every matching ``affected[]``
entry, from ECOSYSTEM and SEMVER ranges only (GIT ranges hold commit hashes, not
versions). Versions are deduplicated and sorted by ecosystem semantics
(``packaging`` for PyPI, ``semver`` for npm); versions that won't parse are kept
and placed last in string order, never dropped.

``recommended_fix`` is the smallest fixed version above the installed one, preferring
stable releases: a pre-release is recommended only if no stable fix is above the
installed version, or the installed version is itself a pre-release.

``fix_available`` is False only with proof: every range of every matching entry must be
readable (``_can_prove_no_fix``) and no fixed version above the installed one. Otherwise it is
None (unknown). When no ``affected[]`` entry matches the package there is also a warning.

``merge`` combines the fix data of one alias group (the same issue published by
several databases), so a fix known to only one of them is still reported.
"""

import logging
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

import semver
from packaging.version import Version

from app.core.text import shorten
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
    # True: a newer fixed version exists. False: every range was readable, and no fixed version
    # is above the installed one (or none is listed). None: unknown. See the module docstring.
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
    entries = matching_affected(vuln, ecosystem, normalized_name)
    if not entries:
        # OSV matched the package, but no affected[] entry names it (as we normalize
        # names), or affected[] is malformed. No entry means no proof of "no fix".
        no_entry = (
            f"{vuln_id}: no affected[] entry for {ecosystem.value} package "
            f"{normalized_name}; fix availability unknown"
        )
        logger.warning("%s", no_entry)
        return FixInfo(
            fixed=(), last_affected=(), recommended_fix=None, fix_available=None, warning=no_entry
        )
    fixed: set[str] = set()
    last_affected: set[str] = set()
    for entry in entries:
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
    if available is False and not all(_can_prove_no_fix(entry, ecosystem) for entry in entries):
        available = None
    return FixInfo(
        fixed=sorted_fixed,
        last_affected=_sorted_versions(ecosystem, last_affected),
        recommended_fix=recommended,
        fix_available=available,
        warning=warning,
    )


def merge(
    infos: Sequence[FixInfo],
    ecosystem: Ecosystem,
    normalized_name: str,
    installed_version: str,
    vuln_id: str,
) -> FixInfo:
    """Combine the fix data of an alias group into one ``FixInfo`` for the kept finding.

    * ``fixed`` / ``last_affected``: the union, sorted as in ``extract``.
    * ``recommended_fix``: recomputed over the union (same rules as ``extract``).
    * ``fix_available``: True if any member is True; False only if every member is
      False; otherwise None (unknown, e.g. one member's details were unavailable).
    * ``warning``: from the recomputation over the union, attributed to ``vuln_id``.
    """
    if not infos:
        raise ValueError("merge() needs at least one FixInfo")
    if len(infos) == 1:
        return infos[0]
    fixed = _sorted_versions(ecosystem, {v for info in infos for v in info.fixed})
    last_affected = _sorted_versions(ecosystem, {v for info in infos for v in info.last_affected})
    states = [info.fix_available for info in infos]
    available: bool | None
    if any(state is True for state in states):
        available = True
    elif all(state is False for state in states):
        available = False
    else:
        available = None
    recommended, _, warning = _recommend(
        ecosystem, fixed, normalized_name, installed_version, vuln_id
    )
    if warning is not None:
        logger.warning("%s", warning)
    return FixInfo(
        fixed=fixed,
        last_affected=last_affected,
        # Only recommend when the group says a fix exists (the two always agree for
        # parseable versions; this keeps the pair consistent if they ever don't).
        recommended_fix=recommended if available else None,
        fix_available=available,
        warning=warning,
    )


def is_major_upgrade(
    ecosystem: Ecosystem, installed: str | None, target: str | None
) -> bool | None:
    """True if moving from ``installed`` to ``target`` crosses a breaking-version boundary.

    PyPI compares (epoch, first release number). npm follows the caret (``^``) rule: the
    first non-zero component of major.minor.patch is the breaking one, so 1.x → 2.x,
    0.1.x → 0.2.x and 0.0.3 → 0.0.4 are all major. None if either version is missing or
    can't be parsed.
    """
    if installed is None or target is None:
        return None
    old = _parse(ecosystem, installed)
    new = _parse(ecosystem, target)
    if old is None or new is None:
        return None
    return _breaking_key(new) > _breaking_key(old)


def highest_version(ecosystem: Ecosystem, versions: Iterable[str]) -> str | None:
    """The highest of ``versions`` by ecosystem ordering; unparseable ones are ignored."""
    parseable = [v for v in versions if _parse(ecosystem, v) is not None]
    if not parseable:
        return None
    return _sorted_versions(ecosystem, parseable)[-1]


def _breaking_key(version: Version | semver.Version) -> tuple[int, int, int]:
    """The part of a version that changes on a breaking (major) release."""
    if isinstance(version, Version):
        return (version.epoch, version.release[0], 0)
    if version.major:
        return (version.major, 0, 0)
    if version.minor:
        return (0, version.minor, 0)
    return (0, 0, version.patch)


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
        range_type = version_range.get("type")
        if not isinstance(range_type, str) or range_type not in _VERSION_RANGE_TYPES:
            continue
        range_events = version_range.get("events")
        if isinstance(range_events, list):
            events.extend(e for e in range_events if isinstance(e, dict))
    return events


def _can_prove_no_fix(entry: JsonObject, ecosystem: Ecosystem) -> bool:
    """Whether the entry has ranges and each of them would show a fix if there was one.

    GIT ranges hold commits, and after ``last_affected`` or ``limit`` later versions may be safe. So
    may those after GHSA's ``last_known_affected_version_range``; its value isn't read, because even
    a malformed one means that the ranges don't say everything.
    """
    specific = entry.get("database_specific")
    if isinstance(specific, dict) and "last_known_affected_version_range" in specific:
        return False
    ranges = entry.get("ranges")
    return (
        isinstance(ranges, list)
        and bool(ranges)
        and all(_is_conclusive(version_range, ecosystem) for version_range in ranges)
    )


def _is_conclusive(version_range: object, ecosystem: Ecosystem) -> bool:
    if not isinstance(version_range, dict):
        return False
    range_type, events = version_range.get("type"), version_range.get("events")
    if not isinstance(range_type, str) or range_type not in _VERSION_RANGE_TYPES:
        return False
    if not isinstance(events, list):
        return False
    introduced = False
    for event in events:
        # OSV allows one key per event.
        if not isinstance(event, dict) or len(event) != 1:
            return False
        [(kind, version)] = event.items()
        if kind not in ("introduced", "fixed") or not isinstance(version, str):
            return False
        # "0" means "from the beginning" and isn't a valid npm version.
        if version != "0" and _parse(ecosystem, version) is None:
            return False
        introduced = introduced or kind == "introduced"
    return introduced


def _parse(ecosystem: Ecosystem, version: str) -> Version | semver.Version | None:
    match ecosystem:
        case Ecosystem.PYPI:
            try:
                return Version(version)
            except ValueError:  # InvalidVersion, or a number too long for int()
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
    """Return (recommended_fix, fix_available, warning).

    ``fix_available`` is False if none of ``sorted_fixed`` is newer; the caller must check that the
    ranges prove it.
    """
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
            f"{vuln_id}: fixed version(s) {', '.join(repr(shorten(v)) for v in unparseable)} "
            f"of {name} "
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
