import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import CHAR, DateTime, Integer, Text, Uuid
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.types import ScanStatus
from app.db.base import Base, CreatedAtMixin, pg_enum

if TYPE_CHECKING:
    from app.db.models.scan_dependency import ScanDependency


def _count() -> Mapped[int]:
    return mapped_column(Integer, default=0, server_default="0")


class Scan(CreatedAtMixin, Base):
    __tablename__ = "scans"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    filename: Mapped[str] = mapped_column(Text)
    format: Mapped[str] = mapped_column(Text)
    ecosystem: Mapped[str] = mapped_column(Text)
    status: Mapped[ScanStatus] = mapped_column(
        pg_enum(ScanStatus, "scan_status"), default=ScanStatus.PENDING
    )
    error: Mapped[str | None] = mapped_column(Text)
    content_sha256: Mapped[str] = mapped_column(CHAR(64))
    # Parser and version-comparison warnings, persisted so GET returns the POST report.
    warnings: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list, server_default="{}")

    total_packages: Mapped[int] = _count()
    vulnerable_packages: Mapped[int] = _count()
    unverifiable_packages: Mapped[int] = _count()
    critical_count: Mapped[int] = _count()
    high_count: Mapped[int] = _count()
    medium_count: Mapped[int] = _count()
    low_count: Mapped[int] = _count()
    none_count: Mapped[int] = _count()  # CVSS 0.0 / rated none (migration 0002)
    unknown_count: Mapped[int] = _count()

    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    dependencies: Mapped[list["ScanDependency"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="ScanDependency.id",
    )
