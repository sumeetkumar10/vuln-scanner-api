"""Scan report returned by POST /api/v1/scans and GET /api/v1/scans/{id}."""

import uuid
from datetime import datetime

from pydantic import BaseModel

from app.core.types import ScanStatus, Severity, SeveritySource
from app.parsers.base import PinStatus


class FindingOut(BaseModel):
    id: str
    aliases: list[str]
    summary: str
    severity: Severity
    severity_source: SeveritySource
    cvss_score: float | None  # one decimal; a JSON number, not a string
    cvss_vector: str | None
    cvss_version: str | None
    fixed_versions: list[str]
    last_affected: list[str]
    recommended_fix: str | None
    fix_available: bool | None  # true / false / null = unknown
    # recommended_fix is a new major version (likely breaking; npm uses the caret rule,
    # so 0.1 → 0.2 counts); null if there is no recommended fix or a version can't be
    # parsed. Computed, not stored.
    major_upgrade: bool | None
    url: str


class PackageReport(BaseModel):
    name: str
    version: str | None
    raw_spec: str
    pin_status: PinStatus
    unverifiable_reason: str | None
    is_dev: bool
    # Highest recommended_fix among findings with fix_available true; null if none.
    # It is NOT a promise that the package is then clean: it isn't checked against every
    # finding's affected ranges, and findings without a confirmed fix stay unresolved.
    recommended_version: str | None
    # recommended_version is a new major version (npm: caret rule, so 0.1 → 0.2 counts);
    # null if there is no recommended_version or a version can't be parsed. Computed.
    major_upgrade: bool | None
    # Findings whose fix_available is false or null: upgrading to recommended_version
    # does not address them.
    unresolved_findings: int
    findings: list[FindingOut]


class SeverityCounts(BaseModel):
    critical: int
    high: int
    medium: int
    low: int
    none: int
    unknown: int


class Summary(BaseModel):
    total_packages: int
    vulnerable_packages: int
    unverifiable_packages: int
    findings_by_severity: SeverityCounts


class ScanReport(BaseModel):
    id: uuid.UUID
    status: ScanStatus
    error: str | None
    filename: str
    format: str
    ecosystem: str
    created_at: datetime
    completed_at: datetime | None
    warnings: list[str]
    # Null, and packages empty, unless the scan completed: a failed or pending scan
    # must never read as "no vulnerabilities".
    summary: Summary | None
    packages: list[PackageReport]
