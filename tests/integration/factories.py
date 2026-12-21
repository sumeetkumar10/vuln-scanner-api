"""Builders for ORM objects with valid defaults (override any field by keyword)."""

import hashlib
from decimal import Decimal
from typing import Any

from app.core.types import ScanStatus, Severity, SeveritySource
from app.db.models import Finding, Scan, ScanDependency
from app.parsers.base import PinStatus


def make_scan(**overrides: Any) -> Scan:  # Any: forwards arbitrary column values
    fields: dict[str, Any] = {
        "filename": "requirements.txt",
        "format": "requirements.txt",
        "ecosystem": "PyPI",
        "status": ScanStatus.COMPLETED,
        "content_sha256": hashlib.sha256(b"requests==2.31.0\n").hexdigest(),
    }
    fields.update(overrides)
    return Scan(**fields)


def make_pinned(
    name: str = "requests",
    version: str | None = "2.31.0",  # None only to test the CHECK constraints
    **overrides: Any,
) -> ScanDependency:
    fields: dict[str, Any] = {
        "name": name,
        "normalized_name": name.lower(),
        "version": version,
        "raw_spec": f"{name}=={version}",
        "pin_status": PinStatus.PINNED,
    }
    fields.update(overrides)
    return ScanDependency(**fields)


def make_unverifiable(name: str = "flask", spec: str = ">=2.0", **overrides: Any) -> ScanDependency:
    fields: dict[str, Any] = {
        "name": name,
        "normalized_name": name.lower(),
        "version": None,
        "raw_spec": f"{name}{spec}",
        "pin_status": PinStatus.UNVERIFIABLE,
        "unverifiable_reason": f"version range {spec}",
    }
    fields.update(overrides)
    return ScanDependency(**fields)


def make_finding(vuln_id: str = "GHSA-9hjg-9r4m-mvj7", **overrides: Any) -> Finding:
    fields: dict[str, Any] = {
        "vuln_id": vuln_id,
        "aliases": ["CVE-2024-47081", "PYSEC-2026-1872"],
        "summary": "Requests .netrc credentials leak",
        "severity": Severity.MEDIUM,
        "cvss_score": Decimal("5.3"),
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
        "cvss_version": "3.1",
        "severity_source": SeveritySource.CVSS,
        "fixed_versions": ["2.32.4"],
        "last_affected": [],
        "recommended_fix": "2.32.4",
        "fix_available": True,
    }
    fields.update(overrides)
    return Finding(**fields)
