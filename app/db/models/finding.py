from decimal import Decimal
from typing import TYPE_CHECKING

from sqlalchemy import BigInteger, Boolean, ForeignKey, Numeric, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.types import Severity, SeveritySource
from app.db.base import Base, pg_enum

if TYPE_CHECKING:
    from app.db.models.scan_dependency import ScanDependency


class Finding(Base):
    """One vulnerability (one alias group) of one dependency, as of scan time.

    Severity and fixes are copied here so a past report stays the same after the
    advisory changes. ``vuln_id`` is not a foreign key: findings whose details
    returned 404 have no cached record.
    """

    __tablename__ = "findings"
    __table_args__ = (
        # Also serves lookups by scan_dependency_id (leading column): no separate index.
        UniqueConstraint("scan_dependency_id", "vuln_id"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    scan_dependency_id: Mapped[int] = mapped_column(
        ForeignKey("scan_dependencies.id", ondelete="CASCADE")
    )
    vuln_id: Mapped[str] = mapped_column(Text, index=True)  # "which scans have X"
    aliases: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list, server_default="{}")
    summary: Mapped[str] = mapped_column(Text)
    severity: Mapped[Severity] = mapped_column(pg_enum(Severity, "severity"))
    cvss_score: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))
    cvss_vector: Mapped[str | None] = mapped_column(Text)
    cvss_version: Mapped[str | None] = mapped_column(Text)
    severity_source: Mapped[SeveritySource] = mapped_column(
        pg_enum(SeveritySource, "severity_source")
    )
    fixed_versions: Mapped[list[str]] = mapped_column(
        ARRAY(Text), default=list, server_default="{}"
    )
    last_affected: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list, server_default="{}")
    recommended_fix: Mapped[str | None] = mapped_column(Text)
    # True: newer fix exists; False: checked, none newer; NULL: unknown.
    fix_available: Mapped[bool | None] = mapped_column(Boolean)

    dependency: Mapped["ScanDependency"] = relationship(back_populates="findings")
