"""Cache of full OSV records (``osv_vulnerabilities``).

A cached record is never replaced by an older one: the upsert only updates when the
incoming ``modified`` is at least the stored one. Repositories never commit.
"""

import logging
from collections.abc import Collection, Iterable, Iterator, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.types import JsonObject
from app.db.models import OsvVulnerability

logger = logging.getLogger(__name__)

# Rows/ids per statement, to stay well under PostgreSQL's 32767 bind-parameter limit.
_CHUNK = 1000


class VulnCacheRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_many(self, ids: Collection[str]) -> dict[str, OsvVulnerability]:
        """Return the cached records among ``ids`` (missing ids are simply absent)."""
        found: dict[str, OsvVulnerability] = {}
        for chunk in _chunks(sorted(set(ids)), _CHUNK):
            stmt = (
                select(OsvVulnerability)
                .where(OsvVulnerability.id.in_(chunk))
                .execution_options(populate_existing=True)
            )
            for row in (await self._session.execute(stmt)).scalars():
                found[row.id] = row
        return found

    async def upsert_many(self, records: Iterable[JsonObject]) -> int:
        """Insert or refresh records; return how many were eligible for caching.

        A record without an ``id``, or with a missing/invalid ``modified`` or an invalid
        ``withdrawn`` timestamp, is not cached (logged). The caller still uses it for the
        scan, so nothing is dropped from a report.

        Rows are written in the order of their ids, across all statements. Every transaction then
        locks them in the same order, so concurrent scans wait for each other but can't deadlock.
        """
        # One row per id: ON CONFLICT can't touch the same row twice in one statement.
        rows: dict[str, _Row] = {}
        for record in records:
            row = _row(record)
            if row is None:
                continue
            current = rows.get(row.id)
            if current is None or row.modified >= current.modified:
                rows[row.id] = row
        table = OsvVulnerability.__table__
        for chunk in _chunks(sorted(rows.values(), key=lambda row: row.id), _CHUNK):
            stmt = insert(OsvVulnerability).values([asdict(row) for row in chunk])
            stmt = stmt.on_conflict_do_update(
                index_elements=[table.c.id],
                set_={
                    "modified": stmt.excluded.modified,
                    "withdrawn": stmt.excluded.withdrawn,
                    "data": stmt.excluded.data,
                    "fetched_at": func.now(),
                },
                where=stmt.excluded.modified >= table.c.modified,
            )
            await self._session.execute(stmt)
        return len(rows)


@dataclass(frozen=True, slots=True)
class _Row:
    id: str
    modified: datetime
    withdrawn: datetime | None
    data: JsonObject


def _row(record: JsonObject) -> _Row | None:
    vuln_id = record.get("id")
    if not isinstance(vuln_id, str) or not vuln_id:
        logger.warning("OSV record without an id not cached")
        return None
    modified = _timestamp(record.get("modified"))
    if modified is None:
        logger.warning("OSV record %s not cached: missing or invalid 'modified'", vuln_id)
        return None
    raw_withdrawn = record.get("withdrawn")
    withdrawn = _timestamp(raw_withdrawn)
    if raw_withdrawn is not None and withdrawn is None:
        logger.warning("OSV record %s not cached: invalid 'withdrawn'", vuln_id)
        return None
    return _Row(vuln_id, modified, withdrawn, record)


def _timestamp(value: object) -> datetime | None:
    """Parse an OSV RFC 3339 timestamp; must carry a timezone (OSV uses UTC 'Z')."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)  # 3.11+: accepts 'Z', truncates >6 digits
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _chunks[T](items: Sequence[T], size: int) -> Iterator[Sequence[T]]:
    for start in range(0, len(items), size):
        yield items[start : start + size]
