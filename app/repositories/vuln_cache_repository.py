"""Cache of full OSV records (``osv_vulnerabilities``).

A cached record is never replaced by an older one: the upsert only updates when the
incoming ``modified`` is at least the stored one, or the stored record can't be right: it has
another id than its key, or a ``modified`` in the future. A record with a ``modified`` in the
future is never cached, because no correction could replace it. Repositories never commit.
"""

import logging
from collections.abc import Collection, Iterable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import DBAPIError, StatementError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.advisory import read_withdrawn, timestamp
from app.core.types import JsonObject
from app.db.models import OsvVulnerability

logger = logging.getLogger(__name__)

# Rows/ids per statement, to stay well under PostgreSQL's 32767 bind-parameter limit.
_CHUNK = 1000
# After this many refused records in a scan the rest isn't tried: the problem is then probably not
# the records, and finding each refused one takes several statements.
_MAX_REFUSED = 100
# SQLSTATE classes that are about the data itself: data exception, integrity constraint violation
# and program limit exceeded (e.g. nested too deeply).
_REFUSED_CLASSES = ("22", "23", "54")


class VulnCacheRepository:
    def __init__(
        self, session: AsyncSession, *, refused: int = 0, now: datetime | None = None
    ) -> None:
        """``refused``: how many records were already refused earlier in the same scan.
        ``now``: the time of the scan; a ``modified`` or ``withdrawn`` after it is in the future.
        """
        self._session = session
        self._now = now or datetime.now(UTC)
        self.refused = refused

    @property
    def gave_up(self) -> bool:
        return self.refused >= _MAX_REFUSED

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
        """Insert or refresh records; return how many the database accepted.

        A record without an ``id``, with a missing, invalid or future ``modified``, or with an
        invalid or future ``withdrawn``, is not cached (logged). The caller still uses it for the
        scan, so nothing is dropped from a report.

        A record that the database refuses is skipped: its chunk is undone and written again in
        halves until only that record is left. Any other database error is raised.

        Rows are written in the order of their ids, across all statements. Every transaction then
        locks them in the same order, so concurrent scans wait for each other but can't deadlock.
        This holds for the halves too, because undoing a chunk also releases its locks.
        """
        # One row per id: ON CONFLICT can't touch the same row twice in one statement.
        rows: dict[str, _Row] = {}
        for record in records:
            row = _row(record, self._now)
            if row is None:
                continue
            if row.modified > self._now:
                logger.warning("OSV record %s not cached: 'modified' is in the future", row.id)
                continue
            current = rows.get(row.id)
            if current is None or row.modified >= current.modified:
                rows[row.id] = row
        pending = list(_chunks(sorted(rows.values(), key=lambda row: row.id), _CHUNK))
        pending.reverse()  # used as a stack, so that ids stay in order
        written = 0
        reason = None
        while pending and not self.gave_up:
            chunk = pending.pop()
            try:
                async with self._session.begin_nested():
                    await self._upsert(chunk)
            except StatementError as exc:
                if not _is_refusal(exc):
                    raise
                if len(chunk) > 1:
                    half = len(chunk) // 2
                    pending += [chunk[half:], chunk[:half]]
                    continue
                self.refused += 1
                reason = f"{type(exc).__name__} (SQLSTATE {_sqlstate(exc)})"
            else:
                written += len(chunk)
        if reason is not None:
            # The type only: a message could quote the advisories.
            logger.warning(
                "OSV: could not cache %d of %d records: %s", len(rows) - written, len(rows), reason
            )
        return written

    async def _upsert(self, rows: Sequence["_Row"]) -> None:
        table = OsvVulnerability.__table__
        stmt = insert(OsvVulnerability).values(
            # Not asdict(), which would copy the whole record.
            [
                {"id": r.id, "modified": r.modified, "withdrawn": r.withdrawn, "data": r.data}
                for r in rows
            ]
        )
        stmt = stmt.on_conflict_do_update(
            index_elements=[table.c.id],
            set_={
                "modified": stmt.excluded.modified,
                "withdrawn": stmt.excluded.withdrawn,
                "data": stmt.excluded.data,
                "fetched_at": func.now(),
            },
            where=or_(
                stmt.excluded.modified >= table.c.modified,
                table.c.modified > self._now,
                table.c.data["id"].astext.is_distinct_from(table.c.id),
            ),
        )
        await self._session.execute(stmt)


def _sqlstate(exc: StatementError) -> str | None:
    return getattr(exc.orig, "sqlstate", None)


def _is_refusal(exc: StatementError) -> bool:
    """Whether the error is about a value in the statement, not about the database."""
    if not isinstance(exc, DBAPIError):
        return True  # raised while the values were being converted
    if sqlstate := _sqlstate(exc):
        return sqlstate.startswith(_REFUSED_CLASSES)
    # asyncpg checks values itself and raises its DataError, a ValueError, without a SQLSTATE.
    return isinstance(getattr(exc.orig, "__cause__", None), ValueError)


@dataclass(frozen=True, slots=True)
class _Row:
    id: str
    modified: datetime
    withdrawn: datetime | None
    data: JsonObject


def _row(record: JsonObject, now: datetime | None = None) -> _Row | None:
    vuln_id = record.get("id")
    if not isinstance(vuln_id, str) or not vuln_id:
        logger.warning("OSV record without an id not cached")
        return None
    modified = timestamp(record.get("modified"))
    if modified is None:
        logger.warning("OSV record %s not cached: missing or invalid 'modified'", vuln_id)
        return None
    withdrawn = read_withdrawn(record, now)
    if withdrawn.invalid:
        logger.warning("OSV record %s not cached: invalid 'withdrawn'", vuln_id)
        return None
    return _Row(vuln_id, modified, withdrawn.at, record)


def _chunks[T](items: Sequence[T], size: int) -> Iterator[Sequence[T]]:
    for start in range(0, len(items), size):
        yield items[start : start + size]
