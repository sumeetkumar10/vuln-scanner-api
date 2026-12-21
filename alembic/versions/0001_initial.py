"""Initial schema: scans, scan_dependencies, findings, osv_vulnerabilities.

Revision ID: 0001
Revises:
Create Date: 2026-12-20 23:47:50.704595
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "osv_vulnerabilities",
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("modified", sa.DateTime(timezone=True), nullable=False),
        sa.Column("withdrawn", sa.DateTime(timezone=True), nullable=True),
        sa.Column("data", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "fetched_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_osv_vulnerabilities")),
    )
    op.create_table(
        "scans",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("filename", sa.Text(), nullable=False),
        sa.Column("format", sa.Text(), nullable=False),
        sa.Column("ecosystem", sa.Text(), nullable=False),
        sa.Column(
            "status", sa.Enum("pending", "completed", "failed", name="scan_status"), nullable=False
        ),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("content_sha256", sa.CHAR(length=64), nullable=False),
        sa.Column("warnings", postgresql.ARRAY(sa.Text()), server_default="{}", nullable=False),
        sa.Column("total_packages", sa.Integer(), server_default="0", nullable=False),
        sa.Column("vulnerable_packages", sa.Integer(), server_default="0", nullable=False),
        sa.Column("unverifiable_packages", sa.Integer(), server_default="0", nullable=False),
        sa.Column("critical_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("high_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("medium_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("low_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("unknown_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scans")),
    )
    op.create_table(
        "scan_dependencies",
        sa.Column("id", sa.BigInteger(), nullable=False),
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("normalized_name", sa.Text(), nullable=False),
        sa.Column("version", sa.Text(), nullable=True),
        sa.Column("raw_spec", sa.Text(), nullable=False),
        sa.Column(
            "pin_status", sa.Enum("pinned", "unverifiable", name="pin_status"), nullable=False
        ),
        sa.Column("unverifiable_reason", sa.Text(), nullable=True),
        sa.Column("is_dev", sa.Boolean(), server_default="false", nullable=False),
        sa.CheckConstraint(
            "(pin_status = 'pinned') = (version IS NOT NULL)",
            name=op.f("ck_scan_dependencies_version_iff_pinned"),
        ),
        sa.CheckConstraint(
            "(pin_status = 'unverifiable') = (unverifiable_reason IS NOT NULL)",
            name=op.f("ck_scan_dependencies_reason_iff_unverifiable"),
        ),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            name=op.f("fk_scan_dependencies_scan_id_scans"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scan_dependencies")),
        sa.UniqueConstraint(
            "scan_id",
            "normalized_name",
            "version",
            name=op.f("uq_scan_dependencies_scan_id_normalized_name_version"),
            postgresql_nulls_not_distinct=True,
        ),
    )
    op.create_table(
        "findings",
        sa.Column("id", sa.BigInteger(), nullable=False),
        sa.Column("scan_dependency_id", sa.BigInteger(), nullable=False),
        sa.Column("vuln_id", sa.Text(), nullable=False),
        sa.Column("aliases", postgresql.ARRAY(sa.Text()), server_default="{}", nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column(
            "severity",
            sa.Enum("critical", "high", "medium", "low", "none", "unknown", name="severity"),
            nullable=False,
        ),
        sa.Column("cvss_score", sa.Numeric(precision=3, scale=1), nullable=True),
        sa.Column("cvss_vector", sa.Text(), nullable=True),
        sa.Column("cvss_version", sa.Text(), nullable=True),
        sa.Column(
            "severity_source",
            sa.Enum("cvss", "advisory_label", "none", "unavailable", name="severity_source"),
            nullable=False,
        ),
        sa.Column(
            "fixed_versions", postgresql.ARRAY(sa.Text()), server_default="{}", nullable=False
        ),
        sa.Column(
            "last_affected", postgresql.ARRAY(sa.Text()), server_default="{}", nullable=False
        ),
        sa.Column("recommended_fix", sa.Text(), nullable=True),
        sa.Column("fix_available", sa.Boolean(), nullable=True),
        sa.ForeignKeyConstraint(
            ["scan_dependency_id"],
            ["scan_dependencies.id"],
            name=op.f("fk_findings_scan_dependency_id_scan_dependencies"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_findings")),
        sa.UniqueConstraint(
            "scan_dependency_id", "vuln_id", name=op.f("uq_findings_scan_dependency_id_vuln_id")
        ),
    )
    op.create_index(op.f("ix_findings_vuln_id"), "findings", ["vuln_id"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_findings_vuln_id"), table_name="findings")
    op.drop_table("findings")
    op.drop_table("scan_dependencies")
    op.drop_table("scans")
    op.drop_table("osv_vulnerabilities")
    # drop_table leaves PostgreSQL enum types behind; without this a second upgrade fails.
    for enum_name in ("severity_source", "severity", "pin_status", "scan_status"):
        sa.Enum(name=enum_name).drop(op.get_bind(), checkfirst=True)
