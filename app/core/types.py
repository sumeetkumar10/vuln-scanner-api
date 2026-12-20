from enum import StrEnum
from typing import Any

# A JSON object from an outside source (OSV API records, request bodies we build,
# uploaded package.json / package-lock.json manifests).
# Values are Any because the schema is open and only partly known to us; code that
# reads a field checks its type at that point instead of trusting the shape.
JsonObject = dict[str, Any]


class Severity(StrEnum):
    """Severity rating of a finding (also the DB enum ``severity``)."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"
    UNKNOWN = "unknown"

    @property
    def rank(self) -> int:
        """Higher is more severe. UNKNOWN ranks lowest so a scored finding wins a tie-break."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.NONE: 1,
    Severity.UNKNOWN: 0,
}


class SeveritySource(StrEnum):
    """Where a finding's severity came from."""

    CVSS = "cvss"  # a parsed CVSS vector
    ADVISORY_LABEL = "advisory_label"  # database_specific.severity (GHSA label)
    NONE = "none"  # the record has no usable severity information
    UNAVAILABLE = "unavailable"  # the record itself could not be fetched (404)


class ScanStatus(StrEnum):
    """Lifecycle of a scan (also the DB enum ``scan_status``)."""

    PENDING = "pending"
    COMPLETED = "completed"
    FAILED = "failed"
