from collections.abc import Callable
from decimal import Decimal

import pytest
from sqlalchemy import delete, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.types import ScanStatus, Severity, SeveritySource
from app.db.models import Finding, Scan, ScanDependency
from app.parsers.base import PinStatus
from app.repositories import ScanRepository
from tests.integration.factories import make_finding, make_pinned, make_scan, make_unverifiable

pytestmark = pytest.mark.integration


async def test_values_round_trip(session: AsyncSession) -> None:
    scan = make_scan(warnings=["line 3: skipped -r include", "fix warning"])
    dep = make_pinned()
    dep.findings = [
        make_finding("A-1", severity=Severity.HIGH, cvss_score=Decimal("7.7"), fix_available=True),
        make_finding("A-2", fix_available=False, recommended_fix=None, fixed_versions=[]),
        make_finding(
            "A-3",
            severity=Severity.UNKNOWN,
            severity_source=SeveritySource.UNAVAILABLE,
            cvss_score=None,
            cvss_vector=None,
            cvss_version=None,
            fixed_versions=[],
            recommended_fix=None,
            fix_available=None,
        ),
    ]
    scan.dependencies = [dep, make_unverifiable()]
    await ScanRepository(session).add(scan)
    session.expunge_all()

    loaded = await ScanRepository(session).get_with_findings(scan.id)
    assert loaded is not None
    assert loaded.warnings == ["line 3: skipped -r include", "fix warning"]
    assert loaded.status is ScanStatus.COMPLETED
    assert loaded.created_at.tzinfo is not None
    pinned, unverifiable = loaded.dependencies
    assert pinned.pin_status is PinStatus.PINNED
    assert (unverifiable.version, unverifiable.unverifiable_reason) == (None, "version range >=2.0")
    first, second, third = pinned.findings
    assert (first.severity, first.cvss_score, first.fix_available) == (
        Severity.HIGH,
        Decimal("7.7"),
        True,
    )
    assert first.aliases == ["CVE-2024-47081", "PYSEC-2026-1872"]
    assert second.fix_available is False
    assert (third.fix_available, third.cvss_score, third.severity_source) == (
        None,
        None,
        SeveritySource.UNAVAILABLE,
    )


async def test_enums_store_lowercase_values(session: AsyncSession) -> None:
    scan = make_scan(status=ScanStatus.FAILED, error="OSV unavailable")
    dep = make_pinned()
    dep.findings = [make_finding(severity=Severity.CRITICAL)]
    scan.dependencies = [dep]
    await ScanRepository(session).add(scan)
    row = (
        await session.execute(
            text(
                "SELECT s.status::text, d.pin_status::text, f.severity::text, "
                "f.severity_source::text FROM scans s "
                "JOIN scan_dependencies d ON d.scan_id = s.id "
                "JOIN findings f ON f.scan_dependency_id = d.id WHERE s.id = :id"
            ),
            {"id": scan.id},
        )
    ).one()
    assert tuple(row) == ("failed", "pinned", "critical", "cvss")


async def test_server_defaults(session: AsyncSession) -> None:
    row = (
        await session.execute(
            text(
                "INSERT INTO scans (id, filename, format, ecosystem, status, content_sha256) "
                "VALUES (gen_random_uuid(), 'f', 'requirements.txt', 'PyPI', 'pending', "
                "repeat('0', 64)) RETURNING warnings, total_packages, unknown_count, created_at"
            )
        )
    ).one()
    assert row.warnings == []
    assert (row.total_packages, row.unknown_count) == (0, 0)
    assert row.created_at is not None


async def test_unverifiable_duplicates_collide(session: AsyncSession) -> None:
    # NULLS NOT DISTINCT: two unverifiable entries of one name are the same dependency.
    scan = make_scan()
    scan.dependencies = [make_unverifiable("flask", ">=2.0"), make_unverifiable("flask", "<3")]
    session.add(scan)
    with pytest.raises(IntegrityError, match="uq_scan_dependencies"):
        await session.flush()


async def test_pinned_duplicates_collide(session: AsyncSession) -> None:
    scan = make_scan()
    scan.dependencies = [make_pinned("requests", "2.31.0"), make_pinned("requests", "2.31.0")]
    session.add(scan)
    with pytest.raises(IntegrityError, match="uq_scan_dependencies"):
        await session.flush()


async def test_same_name_different_versions_allowed(session: AsyncSession) -> None:
    scan = make_scan()
    scan.dependencies = [
        make_pinned("requests", "2.31.0"),
        make_pinned("requests", "2.32.0"),
        make_unverifiable("requests"),
    ]
    await ScanRepository(session).add(scan)


@pytest.mark.parametrize(
    ("dependency", "constraint"),
    [
        (lambda: make_pinned(version=None), "version_iff_pinned"),
        (lambda: make_unverifiable(version="1.0"), "version_iff_pinned"),
        (lambda: make_unverifiable(unverifiable_reason=None), "reason_iff_unverifiable"),
        (lambda: make_pinned(unverifiable_reason="why"), "reason_iff_unverifiable"),
    ],
)
async def test_pin_status_checks(
    session: AsyncSession, dependency: Callable[[], ScanDependency], constraint: str
) -> None:
    scan = make_scan()
    scan.dependencies = [dependency()]
    session.add(scan)
    with pytest.raises(IntegrityError, match=constraint):
        await session.flush()


async def test_duplicate_finding_per_dependency_rejected(session: AsyncSession) -> None:
    scan = make_scan()
    dep = make_pinned()
    dep.findings = [make_finding("GHSA-x"), make_finding("GHSA-x")]
    scan.dependencies = [dep]
    session.add(scan)
    with pytest.raises(IntegrityError, match="uq_findings_scan_dependency_id_vuln_id"):
        await session.flush()


async def test_deleting_a_scan_cascades_in_the_database(session: AsyncSession) -> None:
    scan = make_scan()
    dep = make_pinned()
    dep.findings = [make_finding("GHSA-a"), make_finding("GHSA-b")]
    scan.dependencies = [dep, make_unverifiable()]
    await ScanRepository(session).add(scan)
    dep_id = dep.id
    session.expunge_all()

    # Core DELETE, so only the database's ON DELETE CASCADE can remove the children.
    await session.execute(delete(Scan).where(Scan.id == scan.id))
    deps = await session.scalar(
        select(func.count()).select_from(ScanDependency).where(ScanDependency.scan_id == scan.id)
    )
    findings = await session.scalar(
        select(func.count()).select_from(Finding).where(Finding.scan_dependency_id == dep_id)
    )
    assert (deps, findings) == (0, 0)
