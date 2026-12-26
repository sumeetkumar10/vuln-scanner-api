"""Read-only helpers for raw OSV vulnerability records.

Records come from outside, so every field is type-checked where it is read. A field
with the wrong shape is treated as missing and logged; it never raises, so one bad
advisory can't fail a scan.
"""

import logging
from collections.abc import Collection
from datetime import datetime
from typing import Any

from packaging.utils import canonicalize_name
from packaging.version import Version

from app.core.advisory import read_withdrawn
from app.core.types import JsonObject
from app.parsers.base import Ecosystem

logger = logging.getLogger(__name__)

type Package = tuple[Ecosystem, str]  # with the normalized name

NO_SUMMARY = "(no summary)"
_SUMMARY_MAX = 300
_MAX_SHARED = 20  # characters; longer text rarely repeats
_ECOSYSTEMS = list(Ecosystem)  # a list, because the value looked up may not be hashable


def record_id(vuln: JsonObject) -> str:
    vuln_id = vuln.get("id")
    return vuln_id if isinstance(vuln_id, str) else "<no id>"


def normalize_name(ecosystem: Ecosystem, name: str) -> str:
    """Normalize a package name the same way the parsers do (PEP 503 for PyPI)."""
    match ecosystem:
        case Ecosystem.PYPI:
            return canonicalize_name(name)
        case Ecosystem.NPM:
            return name  # npm names are case-sensitive in OSV


def query_version(ecosystem: Ecosystem, version: str) -> str:
    """The version to ask OSV about: PyPI versions without their local part.

    PyPI advisories name public versions, but 2.6.0+cu118 sorts above 2.6.0, so OSV
    leaves out advisories whose ``last_affected`` is 2.6.0. Anything that isn't valid
    PEP 440 is returned unchanged, as are npm versions (semver ignores build metadata).
    """
    match ecosystem:
        case Ecosystem.PYPI:
            try:
                Version(version)
            except ValueError:  # InvalidVersion, or a number too long for int()
                return version
            return version.partition("+")[0]
        case Ecosystem.NPM:
            return version


def matching_affected(
    vuln: JsonObject, ecosystem: Ecosystem, normalized_name: str
) -> list[JsonObject]:
    """Return the ``affected[]`` entries for this package, in record order."""
    return _affected_entries(vuln, {(ecosystem, normalized_name)})


def _affected_entries(vuln: JsonObject, packages: Collection[Package]) -> list[JsonObject]:
    affected = vuln.get("affected")
    if affected is None:
        return []
    if not isinstance(affected, list):
        logger.warning("OSV record %s: 'affected' is not a list", record_id(vuln))
        return []
    return [entry for entry in affected if _package(entry) in packages]


def _package(entry: object) -> Package | None:
    """The normalized package of an ``affected[]`` entry; None if malformed or not supported."""
    package = entry.get("package") if isinstance(entry, dict) else None
    if not isinstance(package, dict):
        return None
    ecosystem, name = package.get("ecosystem"), package.get("name")
    if not isinstance(name, str) or ecosystem not in _ECOSYSTEMS:
        return None
    return Ecosystem(ecosystem), normalize_name(Ecosystem(ecosystem), name)


def is_withdrawn(vuln: JsonObject, now: datetime | None = None) -> bool:
    return read_withdrawn(vuln, now).at is not None


def summary_text(vuln: JsonObject) -> str:
    """The first line of the summary or the details, shortened. Its own result stays the same."""
    for key in ("summary", "details"):
        text = vuln.get(key)
        if isinstance(text, str) and text.strip():
            line = text.strip().splitlines()[0].strip()
            return line if len(line) <= _SUMMARY_MAX else line[: _SUMMARY_MAX - 1] + "…"
    return NO_SUMMARY


# ------------------------------------------------------------------ what the report needs

# The only place that says which fields are kept of a record while a scan runs. Code that builds the
# report must not read any others; tests/unit/test_report_record.py fails if it does.
_RECORD_FIELDS = ("id", "aliases", "withdrawn", "severity")
_DATABASE_FIELDS = ("severity",)
_ENTRY_FIELDS = ("ranges", "severity")
_ENTRY_DATABASE_FIELDS = ("last_known_affected_version_range",)
_PACKAGE_FIELDS = ("ecosystem", "name")


def report_record(
    vuln: JsonObject, packages: Collection[Package], shared: dict[str, str] | None = None
) -> JsonObject:
    """A small copy of a record for the report on ``packages`` (normalized names).

    A scan can need 30,000 records, and most of their size is text, links, version lists and other
    packages. The report built from the copy is the same. The full record is what is cached.

    Records given the same ``shared`` dict have one copy of each key and short text. It must belong
    to one scan. Not ``sys.intern``: some versions of Python 3.12 never free interned text.
    """
    if shared is None:
        shared = {}
    kept = _pick(vuln, _RECORD_FIELDS, shared)
    kept["summary"] = summary_text(vuln)
    kept |= _pick_database_specific(vuln, _DATABASE_FIELDS, shared)
    if "affected" in vuln:
        kept["affected"] = [
            {
                "package": _pick(entry["package"], _PACKAGE_FIELDS, shared),
                **_pick(entry, _ENTRY_FIELDS, shared),
                **_pick_database_specific(entry, _ENTRY_DATABASE_FIELDS, shared),
            }
            for entry in _affected_entries(vuln, packages)
        ]
    return kept


def _pick(source: JsonObject, fields: tuple[str, ...], shared: dict[str, str]) -> JsonObject:
    return {field: _shared(source[field], shared) for field in fields if field in source}


def _pick_database_specific(
    source: JsonObject, fields: tuple[str, ...], shared: dict[str, str]
) -> JsonObject:
    """``database_specific`` with only ``fields``: nothing if missing, empty if malformed."""
    if "database_specific" not in source:
        return {}
    specific = source["database_specific"]
    picked = _pick(specific, fields, shared) if isinstance(specific, dict) else {}
    return {"database_specific": picked}


def _shared(value: Any, shared: dict[str, str]) -> Any:  # Any: JSON of every type
    """The same JSON, with keys and short text taken from ``shared`` if they are already there.

    Every parsed record has its own copies of "events", "ECOSYSTEM", "0" and so on.
    """
    if isinstance(value, dict):
        return {shared.setdefault(key, key): _shared(v, shared) for key, v in value.items()}
    if isinstance(value, list):
        return [_shared(item, shared) for item in value]
    if isinstance(value, str) and len(value) <= _MAX_SHARED:
        return shared.setdefault(value, value)
    return value
