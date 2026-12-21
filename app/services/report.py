"""Build the API report from stored rows only, so POST and GET return the same report."""

from urllib.parse import quote

from app.core.types import ScanStatus
from app.db.models import Finding, Scan, ScanDependency
from app.parsers.base import Ecosystem
from app.schemas.scan import FindingOut, PackageReport, ScanReport, SeverityCounts, Summary
from app.services.fixed_versions import highest_version, is_major_upgrade


def build_report(scan: Scan, url_template: str) -> ScanReport:
    completed = scan.status is ScanStatus.COMPLETED
    ecosystem = _ecosystem(scan.ecosystem)
    return ScanReport(
        id=scan.id,
        status=scan.status,
        error=scan.error,
        filename=scan.filename,
        format=scan.format,
        ecosystem=scan.ecosystem,
        created_at=scan.created_at,
        completed_at=scan.completed_at,
        warnings=list(scan.warnings),
        summary=_summary(scan) if completed else None,
        packages=(
            [_package(dep, ecosystem, url_template) for dep in scan.dependencies]
            if completed
            else []
        ),
    )


def _summary(scan: Scan) -> Summary:
    return Summary(
        total_packages=scan.total_packages,
        vulnerable_packages=scan.vulnerable_packages,
        unverifiable_packages=scan.unverifiable_packages,
        findings_by_severity=SeverityCounts(
            critical=scan.critical_count,
            high=scan.high_count,
            medium=scan.medium_count,
            low=scan.low_count,
            none=scan.none_count,
            unknown=scan.unknown_count,
        ),
    )


def _ecosystem(value: str) -> Ecosystem | None:
    try:
        return Ecosystem(value)
    except ValueError:
        return None


def _package(dep: ScanDependency, ecosystem: Ecosystem | None, url_template: str) -> PackageReport:
    findings = [_finding(f, ecosystem, dep.version, url_template) for f in dep.findings]
    # Highest of the per-finding minimal fixes, from findings with a confirmed fix only.
    # Not checked against every finding's affected ranges (they aren't stored), and it
    # doesn't resolve findings without a confirmed fix: see unresolved_findings.
    recommended_version = (
        highest_version(
            ecosystem,
            [f.recommended_fix for f in findings if f.fix_available is True and f.recommended_fix],
        )
        if ecosystem is not None
        else None
    )
    return PackageReport(
        name=dep.name,
        version=dep.version,
        raw_spec=dep.raw_spec,
        pin_status=dep.pin_status,
        unverifiable_reason=dep.unverifiable_reason,
        is_dev=dep.is_dev,
        recommended_version=recommended_version,
        major_upgrade=(
            is_major_upgrade(ecosystem, dep.version, recommended_version)
            if ecosystem is not None
            else None
        ),
        unresolved_findings=sum(1 for f in findings if f.fix_available is not True),
        findings=findings,
    )


def _finding(
    finding: Finding, ecosystem: Ecosystem | None, installed: str | None, url_template: str
) -> FindingOut:
    return FindingOut(
        id=finding.vuln_id,
        aliases=list(finding.aliases),
        summary=finding.summary,
        severity=finding.severity,
        severity_source=finding.severity_source,
        cvss_score=float(finding.cvss_score) if finding.cvss_score is not None else None,
        cvss_vector=finding.cvss_vector,
        cvss_version=finding.cvss_version,
        fixed_versions=list(finding.fixed_versions),
        last_affected=list(finding.last_affected),
        recommended_fix=finding.recommended_fix,
        fix_available=finding.fix_available,
        major_upgrade=(
            is_major_upgrade(ecosystem, installed, finding.recommended_fix)
            if ecosystem is not None
            else None
        ),
        url=url_template.format(id=quote(finding.vuln_id, safe="")),
    )
