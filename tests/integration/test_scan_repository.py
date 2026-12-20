import uuid

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.types import ScanStatus
from app.db.models import Scan
from app.repositories import ScanRepository
from tests.integration.factories import make_finding, make_pinned, make_scan, make_unverifiable

pytestmark = pytest.mark.integration


def _snapshot(scan: Scan) -> tuple[object, ...]:
    """Everything a report is built from, in order."""
    return (
        scan.id,
        scan.status,
        scan.warnings,
        scan.created_at,
        [
            (
                d.id,
                d.name,
                d.version,
                d.pin_status,
                [(f.id, f.vuln_id, f.severity, f.cvss_score, f.fix_available) for f in d.findings],
            )
            for d in scan.dependencies
        ],
    )


def _scan_with_children() -> Scan:
    scan = make_scan(warnings=["w"])
    zebra = make_pinned("zebra", "1.0.0")
    zebra.findings = [make_finding("Z-2"), make_finding("Z-1")]
    alpha = make_pinned("alpha", "2.0.0")
    alpha.findings = [make_finding("A-1", fix_available=None)]
    scan.dependencies = [zebra, alpha, make_unverifiable("middle")]
    return scan


async def test_add_returns_the_saved_scan_fully_loaded(session: AsyncSession) -> None:
    saved = await ScanRepository(session).add(_scan_with_children())
    assert saved.created_at is not None  # server default read back
    # Insertion order is kept (ordered by id), not alphabetical.
    assert [d.name for d in saved.dependencies] == ["zebra", "alpha", "middle"]
    assert [f.vuln_id for f in saved.dependencies[0].findings] == ["Z-2", "Z-1"]
    assert all(d.id is not None for d in saved.dependencies)


async def test_get_returns_the_same_report_data_as_add(session: AsyncSession) -> None:
    repo = ScanRepository(session)
    saved = _snapshot(await repo.add(_scan_with_children()))
    scan_id = saved[0]
    assert isinstance(scan_id, uuid.UUID)
    session.expunge_all()  # force a real reload; lazy loads on detached objects would raise

    loaded = await repo.get_with_findings(scan_id)
    assert loaded is not None
    assert _snapshot(loaded) == saved


async def test_get_unknown_scan(session: AsyncSession) -> None:
    assert await ScanRepository(session).get_with_findings(uuid.uuid4()) is None


async def test_mark_failed(session: AsyncSession) -> None:
    repo = ScanRepository(session)
    scan = await repo.add(make_scan(status=ScanStatus.PENDING))
    assert scan.completed_at is None

    assert await repo.mark_failed(scan.id, "OSV unavailable (503)") is True
    # The already-loaded object is refreshed too.
    assert (scan.status, scan.error) == (ScanStatus.FAILED, "OSV unavailable (503)")
    assert scan.completed_at is not None

    session.expunge_all()
    reloaded = await repo.get_with_findings(scan.id)
    assert reloaded is not None
    assert (reloaded.status, reloaded.error) == (ScanStatus.FAILED, "OSV unavailable (503)")


async def test_mark_failed_unknown_scan(session: AsyncSession) -> None:
    assert await ScanRepository(session).mark_failed(uuid.uuid4(), "x") is False


async def test_repository_does_not_commit(session: AsyncSession) -> None:
    await ScanRepository(session).add(make_scan())
    assert session.in_transaction()
    # The fixture's outer transaction is still open: nothing was committed.
    connection = await session.connection()
    assert connection.in_transaction()
