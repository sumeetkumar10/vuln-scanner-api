"""build_report from in-memory ORM objects (no database)."""

import uuid
from datetime import UTC, datetime

from app.core.types import ScanStatus, Severity, SeveritySource
from app.db.models import Finding, Scan, ScanDependency
from app.parsers.base import PinStatus
from app.services.report import build_report

TEMPLATE = "https://osv.example/{id}"


def _finding(
    vuln_id: str, recommended_fix: str | None, fix_available: bool | None = None
) -> Finding:
    return Finding(
        vuln_id=vuln_id,
        aliases=[],
        summary="s",
        severity=Severity.HIGH,
        cvss_score=None,
        cvss_vector=None,
        cvss_version=None,
        severity_source=SeveritySource.ADVISORY_LABEL,
        fixed_versions=[recommended_fix] if recommended_fix else [],
        last_affected=[],
        recommended_fix=recommended_fix,
        fix_available=recommended_fix is not None if fix_available is None else fix_available,
    )


def _scan(ecosystem: str, version: str | None, findings: list[Finding]) -> Scan:
    return Scan(
        id=uuid.uuid4(),
        filename="f",
        format="requirements.txt",
        ecosystem=ecosystem,
        status=ScanStatus.COMPLETED,
        content_sha256="0" * 64,
        warnings=[],
        created_at=datetime(2026, 12, 21, tzinfo=UTC),
        completed_at=datetime(2026, 12, 21, tzinfo=UTC),
        total_packages=1,
        vulnerable_packages=1,
        unverifiable_packages=0,
        critical_count=0,
        high_count=len(findings),
        medium_count=0,
        low_count=0,
        none_count=0,
        unknown_count=0,
        dependencies=[
            ScanDependency(
                name="pkg",
                normalized_name="pkg",
                version=version,
                raw_spec=f"pkg=={version}" if version else "pkg>=1",
                pin_status=PinStatus.PINNED if version else PinStatus.UNVERIFIABLE,
                unverifiable_reason=None if version else "version range >=1",
                is_dev=False,
                findings=findings,
            )
        ],
    )


def test_major_upgrade_compares_installed_with_recommended_fix() -> None:
    scan = _scan(
        "PyPI",
        "3.2.0",
        [_finding("A", "4.2.26"), _finding("B", "3.2.13"), _finding("C", None)],
    )
    findings = build_report(scan, TEMPLATE).packages[0].findings
    assert [(f.id, f.major_upgrade) for f in findings] == [("A", True), ("B", False), ("C", None)]


def test_major_upgrade_uses_npm_semver() -> None:
    scan = _scan("npm", "1.2.5", [_finding("A", "2.0.0"), _finding("B", "1.2.6")])
    findings = build_report(scan, TEMPLATE).packages[0].findings
    assert [f.major_upgrade for f in findings] == [True, False]


def test_major_upgrade_unknown_for_unknown_ecosystem() -> None:
    scan = _scan("Maven", "1.0", [_finding("A", "2.0")])
    assert build_report(scan, TEMPLATE).packages[0].findings[0].major_upgrade is None


def test_url_from_template_quotes_the_id() -> None:
    scan = _scan("PyPI", "1.0", [_finding("A/B", None)])
    assert build_report(scan, TEMPLATE).packages[0].findings[0].url == ("https://osv.example/A%2FB")


# ------------------------------------------------------- package-level fields


def _unknown_fix(vuln_id: str) -> Finding:
    finding = _finding(vuln_id, None)
    finding.fix_available = None  # e.g. details unavailable (404)
    return finding


def test_recommended_version_is_the_highest_confirmed_fix() -> None:
    scan = _scan(
        "PyPI",
        "1.2",
        [
            _finding("A", "1.9"),
            _finding("B", "1.10"),  # numeric ordering: 1.10 > 1.9
            _finding("C", None),  # fix_available false
            _unknown_fix("D"),
        ],
    )
    package = build_report(scan, TEMPLATE).packages[0]
    assert package.recommended_version == "1.10"
    assert package.major_upgrade is False
    assert package.unresolved_findings == 2  # C (false) and D (null)


def test_recommended_fix_without_confirmed_fix_is_ignored() -> None:
    """Only findings with fix_available true contribute (guards inconsistent rows)."""
    scan = _scan("PyPI", "1.0", [_finding("A", "9.0", fix_available=False), _finding("B", "1.1")])
    package = build_report(scan, TEMPLATE).packages[0]
    assert package.recommended_version == "1.1"
    assert package.unresolved_findings == 1


def test_package_major_upgrade_uses_the_recommended_version() -> None:
    scan = _scan("npm", "0.1.0", [_finding("A", "0.1.4"), _finding("B", "0.2.0")])
    package = build_report(scan, TEMPLATE).packages[0]
    assert package.recommended_version == "0.2.0"
    assert package.major_upgrade is True  # npm 0.x: a minor bump is breaking
    assert [f.major_upgrade for f in package.findings] == [False, True]
    assert package.unresolved_findings == 0


def test_no_confirmed_fix_gives_null_recommendation() -> None:
    scan = _scan("PyPI", "1.0", [_finding("A", None), _unknown_fix("B")])
    package = build_report(scan, TEMPLATE).packages[0]
    assert package.recommended_version is None
    assert package.major_upgrade is None
    assert package.unresolved_findings == 2


def test_package_without_findings() -> None:
    package = build_report(_scan("PyPI", "1.0", []), TEMPLATE).packages[0]
    assert (package.recommended_version, package.major_upgrade, package.unresolved_findings) == (
        None,
        None,
        0,
    )


def test_unverifiable_package_has_no_recommendation() -> None:
    package = build_report(_scan("PyPI", None, []), TEMPLATE).packages[0]
    assert package.recommended_version is None
    assert package.major_upgrade is None


def test_unknown_ecosystem_gives_null_package_fields() -> None:
    package = build_report(_scan("Maven", "1.0", [_finding("A", "2.0")]), TEMPLATE).packages[0]
    assert package.recommended_version is None
    assert package.major_upgrade is None
    assert package.unresolved_findings == 0
