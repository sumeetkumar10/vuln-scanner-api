"""Severity scoring for one OSV record and one affected package.

Source order (first that yields a result wins):
  1. ``affected[].severity`` of the entries matching the package. Within an entry:
     CVSS v4, then v3, then v2. If several entries match, the highest score wins.
  2. top-level ``severity[]`` (v4, then v3, then v2)
  3. ``database_specific.severity`` (GHSA label)
  4. UNKNOWN with source ``none``

Several vectors of the same type: the highest score wins, whatever their order. A vector that won't
parse is logged (ID and type only) and doesn't stop the others.
"""

import logging
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal

from cvss import CVSS2, CVSS3, CVSS4, CVSSError

from app.core.types import JsonObject, Severity, SeveritySource
from app.parsers.base import Ecosystem
from app.services.osv_record import matching_affected, record_id

logger = logging.getLogger(__name__)

_CVSS_TYPES = ("CVSS_V4", "CVSS_V3", "CVSS_V2")  # preference order
_ONE_DECIMAL = Decimal("0.1")

# Rating names returned by the cvss library for v3 and v4.
_RATINGS = {
    "None": Severity.NONE,
    "Low": Severity.LOW,
    "Medium": Severity.MEDIUM,
    "High": Severity.HIGH,
    "Critical": Severity.CRITICAL,
}

# GitHub Advisory Database labels (database_specific.severity).
_LABELS = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


@dataclass(frozen=True, slots=True)
class SeverityResult:
    severity: Severity
    source: SeveritySource
    score: Decimal | None = None  # one decimal place, fits numeric(3,1)
    vector: str | None = None
    version: str | None = None  # "4.0", "3.1", "3.0" or "2.0"


def unavailable() -> SeverityResult:
    """Severity for a finding whose record could not be fetched (kept, never dropped)."""
    return SeverityResult(Severity.UNKNOWN, SeveritySource.UNAVAILABLE)


def score(vuln: JsonObject, ecosystem: Ecosystem, normalized_name: str) -> SeverityResult:
    vuln_id = record_id(vuln)

    per_entry = [
        result
        for entry in matching_affected(vuln, ecosystem, normalized_name)
        if (result := _from_severity_list(entry.get("severity"), vuln_id)) is not None
    ]
    if per_entry:
        # Several matching entries disagree: report the worst (never under-report).
        return _worst(per_entry)

    if (top_level := _from_severity_list(vuln.get("severity"), vuln_id)) is not None:
        return top_level

    if (label := _from_label(vuln, vuln_id)) is not None:
        return label

    return SeverityResult(Severity.UNKNOWN, SeveritySource.NONE)


def _worst(results: list[SeverityResult]) -> SeverityResult:
    return max(results, key=lambda r: (r.score or Decimal(0), r.severity.rank))


def _from_severity_list(items: object, vuln_id: str) -> SeverityResult | None:
    if items is None:
        return None
    if not isinstance(items, list):
        logger.warning("OSV record %s: 'severity' is not a list", vuln_id)
        return None
    for cvss_type in _CVSS_TYPES:
        results: list[SeverityResult] = []
        for item in items:
            if not isinstance(item, dict) or item.get("type") != cvss_type:
                continue
            vector = item.get("score")
            if not isinstance(vector, str):
                logger.warning("OSV record %s: %s score is not a string", vuln_id, cvss_type)
                continue
            try:
                results.append(_score_vector(cvss_type, vector))
            except (CVSSError, KeyError):
                logger.warning("OSV record %s: unparseable %s vector", vuln_id, cvss_type)
        if results:
            return _worst(results)
    return None


def _score_vector(cvss_type: str, vector: str) -> SeverityResult:
    """Score one vector. Raises CVSSError (malformed) or KeyError (unknown rating)."""
    # The cvss library is untyped; values are converted to str/Decimal right here.
    if cvss_type == "CVSS_V4":
        v4 = CVSS4(vector)
        base = _one_decimal(v4.base_score)
        return _result(base, _RATINGS[str(v4.severity)], vector, "4.0")
    if cvss_type == "CVSS_V3":
        v3 = CVSS3(vector)
        base = _one_decimal(v3.base_score)
        version = vector.split("/", 1)[0].removeprefix("CVSS:")
        return _result(base, _RATINGS[str(v3.severities()[0])], vector, version)
    v2 = CVSS2(vector)
    base = _one_decimal(v2.base_score)
    return _result(base, _nvd_v2_rating(base), vector, "2.0")


def _result(base: Decimal, severity: Severity, vector: str, version: str) -> SeverityResult:
    return SeverityResult(severity, SeveritySource.CVSS, base, vector, version)


def _one_decimal(value: object) -> Decimal:
    return Decimal(str(value)).quantize(_ONE_DECIMAL, rounding=ROUND_HALF_UP)


def _nvd_v2_rating(base: Decimal) -> Severity:
    """NVD CVSS v2 bands: 0.0-3.9 low, 4.0-6.9 medium, 7.0-10.0 high."""
    if base < Decimal("4.0"):
        return Severity.LOW
    if base < Decimal("7.0"):
        return Severity.MEDIUM
    return Severity.HIGH


def _from_label(vuln: JsonObject, vuln_id: str) -> SeverityResult | None:
    specific = vuln.get("database_specific")
    if not isinstance(specific, dict):
        return None
    label = specific.get("severity")
    if not isinstance(label, str):
        return None
    severity = _LABELS.get(label.strip().upper())
    if severity is None:
        logger.warning("OSV record %s: unknown advisory severity label", vuln_id)
        return None
    return SeverityResult(severity, SeveritySource.ADVISORY_LABEL)
