"""Persistence of scans with their dependencies and findings.

Repositories never commit: the caller (ScanService, step 6) owns the transaction,
so a failure can't leave a half-saved scan.
"""

import uuid

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.types import ScanStatus
from app.db.models import Scan, ScanDependency


class ScanRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, scan: Scan) -> Scan:
        """Insert a scan with its dependencies and findings; return it re-read from the DB.

        The returned scan is loaded exactly like ``get_with_findings`` (server defaults,
        ids and order included), so the POST report and a later GET are built from the
        same data.
        """
        self._session.add(scan)
        await self._session.flush()
        loaded = await self._load(scan.id, populate_existing=True)
        if loaded is None:  # pragma: no cover - just flushed in this transaction
            raise RuntimeError(f"scan {scan.id} vanished after flush")
        return loaded

    async def complete(self, scan: Scan) -> Scan:
        """Flush the scan's changes, mark it ``completed`` now; return it re-read from the DB.

        ``completed_at`` comes from the database clock, like ``created_at`` and
        ``mark_failed``. The result is loaded like ``get_with_findings``.
        """
        await self._session.flush()
        await self._session.execute(
            update(Scan)
            .where(Scan.id == scan.id)
            .values(status=ScanStatus.COMPLETED, completed_at=func.now())
            .execution_options(synchronize_session=False)
        )
        loaded = await self._load(scan.id, populate_existing=True)
        if loaded is None:  # pragma: no cover - flushed in this transaction
            raise RuntimeError(f"scan {scan.id} vanished after flush")
        return loaded

    async def get_with_findings(self, scan_id: uuid.UUID) -> Scan | None:
        return await self._load(scan_id, populate_existing=False)

    async def mark_failed(self, scan_id: uuid.UUID, error: str) -> bool:
        """Set status ``failed`` with the reason; return False if the scan doesn't exist."""
        stmt = (
            update(Scan)
            .where(Scan.id == scan_id)
            .values(status=ScanStatus.FAILED, error=error, completed_at=func.now())
            .returning(Scan.id)
            .execution_options(synchronize_session=False)
        )
        updated = (await self._session.execute(stmt)).scalar_one_or_none()
        if updated is not None and (cached := await self._session.get(Scan, scan_id)):
            await self._session.refresh(cached)  # keep an already-loaded object in step
        return updated is not None

    async def _load(self, scan_id: uuid.UUID, *, populate_existing: bool) -> Scan | None:
        stmt = (
            select(Scan)
            .where(Scan.id == scan_id)
            .options(selectinload(Scan.dependencies).selectinload(ScanDependency.findings))
            .execution_options(populate_existing=populate_existing)
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()
