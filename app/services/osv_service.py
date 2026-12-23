"""Find the OSV vulnerabilities for pinned dependencies, through the Postgres detail cache.

1. ``query_batch`` lists (id, modified) per dependency. PyPI local versions are asked
   about as their public version (``query_version``).
2. Cache lookup: a cached record is used if its ``modified`` is at least the one
   querybatch returned and it has the right id; otherwise (or if missing) it is fetched with
   ``get_vulns``.
3. Fetched records are upserted into the cache (withdrawn ones too), except any that the database
   refuses. If the write fails, the scan goes on with the records it has. A later scan fetches
   again what isn't cached.
4. IDs whose details returned 404 or can't be read are reported as unavailable (kept, never
   dropped).
5. Withdrawn advisories are removed from the per-dependency lists and reported apart.

Both OSV calls of one scan share a single ``Deadline`` (``OSV_TOTAL_TIMEOUT``).
This service owns its short cache transactions; it holds no transaction open while
waiting on OSV.
"""

import logging
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.clients.osv import OsvClient, OsvQuery
from app.core.types import JsonObject
from app.parsers.base import ParsedDependency
from app.repositories.vuln_cache_repository import VulnCacheRepository
from app.services.osv_record import query_version, record_id

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class OsvResult:
    # Per input dependency, in order: the non-withdrawn OSV ids that affect it.
    # Every id is either in ``records`` or in ``unavailable``.
    vuln_ids: list[list[str]] = field(default_factory=list)
    records: dict[str, JsonObject] = field(default_factory=dict)
    unavailable: set[str] = field(default_factory=set)  # details returned 404 or are unreadable
    unreadable: list[str] = field(default_factory=list)  # sorted; only the unreadable ones
    withdrawn: list[str] = field(default_factory=list)  # sorted; ignored, never reported


class OsvService:
    def __init__(self, client: OsvClient, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._client = client
        self._sessions = sessions

    @property
    def client(self) -> OsvClient:
        return self._client

    async def find_vulns(self, dependencies: Sequence[ParsedDependency]) -> OsvResult:
        queries = [_query(dep) for dep in dependencies]
        if not queries:
            return OsvResult()

        deadline = self._client.new_deadline()  # one budget for both OSV calls
        refs_per_query = await self._client.query_batch(queries, deadline=deadline)

        latest: dict[str, datetime] = {}
        for refs in refs_per_query:
            for ref in refs:
                if ref.id not in latest or _newer(ref.modified, latest[ref.id]):
                    latest[ref.id] = ref.modified

        async with self._sessions.begin() as session:
            cached = await VulnCacheRepository(session).get_many(latest.keys())

        records: dict[str, JsonObject] = {}
        to_fetch: list[str] = []
        for vuln_id, modified in latest.items():
            row = cached.get(vuln_id)
            if (
                row is not None
                and _is_fresh(row.modified, modified)
                and record_id(row.data) == vuln_id
            ):
                records[vuln_id] = row.data
            else:
                to_fetch.append(vuln_id)

        details = await self._client.get_vulns(to_fetch, deadline=deadline)
        if details.records:
            await self._cache(details.records)
        records.update(details.records)
        logger.info(
            "OSV: %d ids, %d from cache, %d fetched, %d unavailable, %d unreadable",
            len(latest),
            len(latest) - len(to_fetch),
            len(details.records),
            len(details.missing),
            len(details.unreadable),
        )

        withdrawn = sorted(vuln_id for vuln_id, record in records.items() if _withdrawn(record))
        if withdrawn:
            logger.info("OSV: ignoring withdrawn advisories %s", ", ".join(withdrawn))
        skip = set(withdrawn)
        return OsvResult(
            vuln_ids=[[ref.id for ref in refs if ref.id not in skip] for refs in refs_per_query],
            records={k: v for k, v in records.items() if k not in skip},
            unavailable={*details.missing, *details.unreadable},
            unreadable=sorted(details.unreadable),
            withdrawn=withdrawn,
        )

    async def _cache(self, records: dict[str, JsonObject]) -> None:
        try:
            async with self._sessions.begin() as session:
                await VulnCacheRepository(session).upsert_many(records.values())
        except SQLAlchemyError as exc:
            # The type only: a message could quote the advisories.
            sqlstate = getattr(getattr(exc, "orig", None), "sqlstate", None)
            logger.warning(
                "OSV: could not cache %d fetched records: %s (SQLSTATE %s)",
                len(records),
                type(exc).__name__,
                sqlstate,
            )


def _query(dep: ParsedDependency) -> OsvQuery:
    if dep.version is None:  # pragma: no cover - callers pass pinned dependencies only
        raise ValueError(f"{dep.name} is not pinned; unverifiable dependencies are never queried")
    return OsvQuery(
        ecosystem=dep.ecosystem.value,
        name=dep.normalized_name,
        version=query_version(dep.ecosystem, dep.version),
    )


def _newer(a: datetime, b: datetime) -> bool:
    try:
        return a > b
    except TypeError:  # naive vs aware: keep the first; freshness check refetches anyway
        return False


def _is_fresh(cached: datetime, listed: datetime) -> bool:
    """Cached copy is usable if it is at least as new as querybatch says."""
    try:
        return cached >= listed
    except TypeError:  # querybatch gave a timezone-less timestamp: can't tell, refetch
        return False


def _withdrawn(record: JsonObject) -> bool:
    value = record.get("withdrawn")
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    # A malformed field must never hide a finding: treat it as not withdrawn.
    logger.warning("OSV record %s: 'withdrawn' is not a string; ignored", record.get("id"))
    return False
