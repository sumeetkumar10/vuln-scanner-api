import uuid
from typing import TYPE_CHECKING

from sqlalchemy import BigInteger, Boolean, CheckConstraint, ForeignKey, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, pg_enum
from app.parsers.base import PinStatus

if TYPE_CHECKING:
    from app.db.models.finding import Finding
    from app.db.models.scan import Scan


class ScanDependency(Base):
    __tablename__ = "scan_dependencies"
    __table_args__ = (
        # Same key as ParsedDependency.dedupe_key; unverifiable deps (version NULL) of the
        # same name collide too. It also serves lookups by scan_id (leading column), so
        # scan_id has no separate index.
        UniqueConstraint(
            "scan_id", "normalized_name", "version", postgresql_nulls_not_distinct=True
        ),
        # The same invariants ParsedDependency enforces.
        CheckConstraint(
            "(pin_status = 'pinned') = (version IS NOT NULL)", name="version_iff_pinned"
        ),
        CheckConstraint(
            "(pin_status = 'unverifiable') = (unverifiable_reason IS NOT NULL)",
            name="reason_iff_unverifiable",
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(Text)
    normalized_name: Mapped[str] = mapped_column(Text)
    version: Mapped[str | None] = mapped_column(Text)
    raw_spec: Mapped[str] = mapped_column(Text)
    pin_status: Mapped[PinStatus] = mapped_column(pg_enum(PinStatus, "pin_status"))
    unverifiable_reason: Mapped[str | None] = mapped_column(Text)
    is_dev: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")

    scan: Mapped["Scan"] = relationship(back_populates="dependencies")
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="dependency",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="Finding.id",
    )
