"""Property test: PostgreSQL stores everything the parsers return, unchanged.

Goes with ``tests/unit/parsers/test_properties.py``, which checks the same rules without a
database and on more examples.
"""

import uuid

import pytest
from hypothesis import HealthCheck, given, settings
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import AppError
from app.parsers.registry import default_registry
from app.repositories.scan_repository import ScanRepository
from app.services.scan_service import _pending_scan
from tests.strategies import hostile

pytestmark = pytest.mark.integration


# The session is shared by all examples; each one is rolled back to a savepoint.
@settings(suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow])
@given(upload=hostile.uploads())
async def test_every_result_can_be_saved(session: AsyncSession, upload: tuple[bytes, str]) -> None:
    content, format_name = upload
    try:
        manifest = default_registry.parse(content, format_name=format_name)
    except AppError:
        return
    savepoint = await session.begin_nested()
    scan = _pending_scan(uuid.uuid4(), "upload", "0" * 64, manifest, manifest.warnings)
    saved = await ScanRepository(session).add(scan)  # read back from the database
    assert saved.warnings == manifest.warnings
    assert [
        (d.name, d.normalized_name, d.version, d.raw_spec, d.unverifiable_reason, d.is_dev)
        for d in saved.dependencies
    ] == [
        (d.name, d.normalized_name, d.version, d.raw_spec, d.unverifiable_reason, d.is_dev)
        for d in manifest.dependencies
    ]
    await savepoint.rollback()
