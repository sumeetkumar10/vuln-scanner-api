"""Turn OSV records into per-package findings: build, alias-dedupe, summarize.

Pure functions, no I/O. For one package:

1. every OSV id that querybatch returned becomes a ``Candidate``: scored from its record,
   or, when the details returned 404 or can't be read, kept as UNKNOWN "details unavailable"
   (never dropped);
2. candidates that share an id or alias (transitively) form one group; the group keeps
   one finding (highest severity, then GHSA, then PYSEC, then lowest id), lists the
   other ids in ``aliases`` and merges the fix data of all members
   (``fixed_versions.merge``);
3. summary counts are computed after deduplication.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from app.core.limits import ParseLimits
from app.core.text import shorten
from app.core.types import JsonObject, Severity
from app.core.warnings import WarningList
from app.parsers.base import Ecosystem
from app.services import fixed_versions, severity
from app.services.fixed_versions import FixInfo
from app.services.severity import SeverityResult

DETAILS_UNAVAILABLE = "details unavailable"
NO_SUMMARY = "(no summary)"
_SUMMARY_MAX = 300
_MAX_IDS_SHOWN = 50
_MAX_ID_SHOWN = 30  # characters, so that 50 ids fit in one warning; real ids are shorter


@dataclass(frozen=True, slots=True)
class Candidate:
    """One OSV id applied to one package, before alias deduplication."""

    vuln_id: str
    keys: frozenset[str]  # the id plus the record's aliases
    summary: str
    severity: SeverityResult
    fix: FixInfo


@dataclass(frozen=True, slots=True)
class FindingData:
    """A finding after alias deduplication, ready to be persisted."""

    vuln_id: str
    aliases: tuple[str, ...]
    summary: str
    severity: SeverityResult
    fix: FixInfo
    warnings: tuple[str, ...] = ()


@dataclass(slots=True)
class SummaryCounts:
    total_packages: int = 0
    vulnerable_packages: int = 0
    unverifiable_packages: int = 0
    by_severity: dict[Severity, int] = field(default_factory=lambda: dict.fromkeys(Severity, 0))


# ------------------------------------------------------------------ candidates


def candidate_from_record(
    vuln_id: str,
    record: JsonObject,
    ecosystem: Ecosystem,
    normalized_name: str,
    installed_version: str,
) -> Candidate:
    return Candidate(
        vuln_id=vuln_id,
        keys=frozenset({vuln_id, *_aliases(record)}),
        summary=_summary(record),
        severity=severity.score(record, ecosystem, normalized_name),
        # No matching affected[] entry → fix unknown + warning (handled by extract).
        fix=fixed_versions.extract(record, ecosystem, normalized_name, installed_version),
    )


def candidate_unavailable(vuln_id: str) -> Candidate:
    """A querybatch id without readable details: kept with UNKNOWN severity."""
    return Candidate(
        vuln_id=vuln_id,
        keys=frozenset({vuln_id}),
        summary=DETAILS_UNAVAILABLE,
        severity=severity.unavailable(),
        fix=fixed_versions.unavailable(),
    )


def _aliases(record: JsonObject) -> list[str]:
    aliases = record.get("aliases")
    if not isinstance(aliases, list):
        return []
    return [alias for alias in aliases if isinstance(alias, str) and alias]


def _summary(record: JsonObject) -> str:
    for key in ("summary", "details"):
        text = record.get(key)
        if isinstance(text, str) and text.strip():
            line = text.strip().splitlines()[0].strip()
            return line if len(line) <= _SUMMARY_MAX else line[: _SUMMARY_MAX - 1] + "…"
    return NO_SUMMARY


# ------------------------------------------------------------------ dedupe


def dedupe_by_alias(
    candidates: Sequence[Candidate],
    ecosystem: Ecosystem,
    normalized_name: str,
    installed_version: str,
) -> list[FindingData]:
    """One finding per alias group, sorted by severity (worst first), then id."""
    parent = list(range(len(candidates)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner: dict[str, int] = {}
    for index, candidate in enumerate(candidates):
        for key in candidate.keys:
            if key in owner:
                parent[find(index)] = find(owner[key])
            else:
                owner[key] = index

    groups: dict[int, list[Candidate]] = {}
    for index, candidate in enumerate(candidates):
        groups.setdefault(find(index), []).append(candidate)

    findings = [
        _merge_group(group, ecosystem, normalized_name, installed_version)
        for group in groups.values()
    ]
    findings.sort(key=lambda f: (-f.severity.severity.rank, f.vuln_id))
    return findings


def _keep_order(candidate: Candidate) -> tuple[int, int, str]:
    vuln_id = candidate.vuln_id
    source = 0 if vuln_id.startswith("GHSA-") else 1 if vuln_id.startswith("PYSEC-") else 2
    return (-candidate.severity.severity.rank, source, vuln_id)


def _merge_group(
    group: list[Candidate], ecosystem: Ecosystem, normalized_name: str, installed_version: str
) -> FindingData:
    kept = min(group, key=_keep_order)
    keys: set[str] = set().union(*(c.keys for c in group))
    fix = fixed_versions.merge(
        [c.fix for c in group], ecosystem, normalized_name, installed_version, kept.vuln_id
    )
    # The merged warning (over the union, under the kept id) plus each member's own,
    # e.g. "no affected[] entry" for one database's copy; exact duplicates removed.
    warnings = dict.fromkeys(w for w in (fix.warning, *(c.fix.warning for c in group)) if w)
    return FindingData(
        vuln_id=kept.vuln_id,
        aliases=tuple(sorted(keys - {kept.vuln_id})),
        summary=kept.summary,
        severity=kept.severity,
        fix=fix,
        warnings=tuple(warnings),
    )


# ------------------------------------------------------------------ summary


def summarize(
    total_packages: int,
    unverifiable_packages: int,
    findings_per_package: Iterable[Sequence[FindingData]],
) -> SummaryCounts:
    counts = SummaryCounts(
        total_packages=total_packages, unverifiable_packages=unverifiable_packages
    )
    for findings in findings_per_package:
        if findings:
            counts.vulnerable_packages += 1
        for finding in findings:
            counts.by_severity[finding.severity.severity] += 1
    return counts


def collect_warnings(
    base: Iterable[str],
    findings: Iterable[FindingData] = (),
    withdrawn: Sequence[str] = (),
    *,
    unreadable: Sequence[str] = (),
    omitted: int = 0,
    limit: int = ParseLimits.max_warnings,
) -> list[str]:
    """The warnings to save: from the parser, the findings, then withdrawn and
    unreadable advisories.

    Exact duplicates are removed. ``omitted`` is how many the parser already left out. Finding
    warnings over the limit are left out too, and the last line says how many in total.
    """
    warnings = WarningList(limit, base, omitted)
    for finding in findings:
        for warning in finding.warnings:
            warnings.add(warning)
    if withdrawn:
        warnings.add_scan_wide(f"ignored withdrawn advisories: {_id_list(withdrawn)}")
    if unreadable:
        warnings.add_scan_wide(
            f"advisory details could not be read, reported as unknown: {_id_list(unreadable)}"
        )
    return warnings.stored()


def _id_list(ids: Sequence[str]) -> str:
    shown = ", ".join(shorten(vuln_id, _MAX_ID_SHOWN) for vuln_id in ids[:_MAX_IDS_SHOWN])
    more = len(ids) - _MAX_IDS_SHOWN
    return f"{shown} and {more} more" if more > 0 else shown
