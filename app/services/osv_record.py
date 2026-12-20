"""Read-only helpers for raw OSV vulnerability records.

Records come from outside, so every field is type-checked where it is read. A field
with the wrong shape is treated as missing and logged; it never raises, so one bad
advisory can't fail a scan.
"""

import logging

from packaging.utils import canonicalize_name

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
