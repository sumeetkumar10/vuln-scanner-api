"""Import all models here so Alembic autogenerate sees them via Base.metadata."""

from app.db.models.finding import Finding
from app.db.models.osv_vulnerability import OsvVulnerability
from app.db.models.scan import Scan
from app.db.models.scan_dependency import ScanDependency

__all__ = ["Finding", "OsvVulnerability", "Scan", "ScanDependency"]
