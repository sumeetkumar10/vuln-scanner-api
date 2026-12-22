"""Read-only helpers for raw OSV vulnerability records.

Records come from outside, so every field is type-checked where it is read. A field
with the wrong shape is treated as missing and logged; it never raises, so one bad
advisory can't fail a scan.
"""

import logging

from packaging.utils import canonicalize_name
from packaging.version import Version

from app.core.types import JsonObject
from app.parsers.base import Ecosystem

logger = logging.getLogger(__name__)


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
    affected = vuln.get("affected")
    if affected is None:
        return []
    if not isinstance(affected, list):
        logger.warning("OSV record %s: 'affected' is not a list", record_id(vuln))
        return []
    matches: list[JsonObject] = []
    for entry in affected:
        if not isinstance(entry, dict):
            continue
        package = entry.get("package")
        if not isinstance(package, dict):
            continue
        name = package.get("name")
        if package.get("ecosystem") != ecosystem.value or not isinstance(name, str):
            continue
        if normalize_name(ecosystem, name) == normalized_name:
            matches.append(entry)
    return matches
