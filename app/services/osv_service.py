"""Find the OSV vulnerabilities for pinned dependencies, through the Postgres detail cache.

1. ``query_batch`` lists (id, modified) per dependency. PyPI local versions are asked
   about as their public version (``query_version``).
2. Cache lookup: a cached record is used if its ``modified`` is at least the one
   querybatch returned and not in the future, and it has the right id; otherwise (or if missing)
   it is fetched with ``get_vulns``.
3. Fetched records are upserted into the cache (withdrawn ones too), except any that the database
   refuses or whose ``modified`` is in the future. If the write fails, the scan goes on with the
   records it has. A later scan fetches again what isn't cached.
   Steps 2 and 3 work in chunks. Of each record only what the report needs is kept
   (``report_record``), because full records of a large scan would take over 500 MB.
4. IDs whose details returned 404 or can't be read are reported as unavailable (kept, never
   dropped).
5. Withdrawn advisories are removed from the per-dependency lists and reported apart. One with an
   invalid ``withdrawn``, or one in the future, is kept, and also reported apart.

Both OSV calls of one scan share a single ``Deadline`` (``OSV_TOTAL_TIMEOUT``). "The future" is
what comes after one reading of the clock at the start.
This service owns its short cache transactions; it holds no transaction open while
waiting on OSV.
"""

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from itertools import batched

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.clients.osv import OsvClient, OsvQuery, VulnRef
from app.core.advisory import read_withdrawn
from app.core.types import JsonObject
from app.db.models import OsvVulnerability
from app.parsers.base import ParsedDependency
from app.repositories.vuln_cache_repository import VulnCacheRepository
from app.services.osv_record import (
    Package,
    is_withdrawn,
    query_version,
    record_id,
    report_record,
)

logger = logging.getLogger(__name__)

# Advisories loaded or fetched, and cached, at a time. Measured with 30,000: 1,000 needs about 15 MB
# more, 100 gains nothing. A scan that hits the deadline loses at most one chunk of what it fetched.
_CHUNK = 250


@dataclass(slots=True)
class OsvResult:
    # Per input dependency, in order: the non-withdrawn OSV ids that affect it.
    # Every id is either in ``records`` or in ``unavailable``.
    vuln_ids: list[list[str]] = field(default_factory=list)
    records: dict[str, JsonObject] = field(default_factory=dict)
    unavailable: set[str] = field(default_factory=set)  # details returned 404 or are unreadable
    unreadable: list[str] = field(default_factory=list)  # sorted; only the unreadable ones
    withdrawn: list[str] = field(default_factory=list)  # sorted; ignored, never reported
    invalid_withdrawn: list[str] = field(default_factory=list)  # sorted; reported as usual


def _utc_now() -> datetime:
    return datetime.now(UTC)


class OsvService:
    def __init__(
        self,
        client: OsvClient,
        sessions: async_sessionmaker[AsyncSession],
        *,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._client = client
        self._sessions = sessions
        self._clock = clock

    @property
    def client(self) -> OsvClient:
        return self._client

    async def find_vulns(self, dependencies: Sequence[ParsedDependency]) -> OsvResult:
        queries = [_query(dep) for dep in dependencies]
        if not queries:
            return OsvResult()

        # One time for the whole scan: for ``withdrawn``, the cache lookups and the cache writes.
        now = self._clock()
        deadline = self._client.new_deadline()  # one budget for both OSV calls
        ids_per_query, latest, packages = _listed(
            dependencies, await self._client.query_batch(queries, deadline=deadline)
        )

        # Only these small copies are kept; full records are gone after their chunk.
        records: dict[str, JsonObject] = {}
        withdrawn: list[str] = []
        invalid_withdrawn: list[str] = []
        shared: dict[str, str] = {}  # text the copies have in common; gone with this call

        def keep(vuln_id: str, record: JsonObject) -> None:
            small = report_record(record, packages[vuln_id], shared)
            if is_withdrawn(small, now):
                withdrawn.append(vuln_id)
                return
            if read_withdrawn(small, now).invalid:
                invalid_withdrawn.append(vuln_id)
            records[vuln_id] = small

        to_fetch: list[str] = []
        for chunk in batched(latest, _CHUNK):
            cached = await self._load(chunk)
            for vuln_id in chunk:
                row = cached.get(vuln_id)
                if (
                    row is not None
                    and _is_fresh(row.modified, latest[vuln_id], now)
                    and record_id(row.data) == vuln_id
                ):
                    keep(vuln_id, row.data)
                else:
                    to_fetch.append(vuln_id)

        missing: list[str] = []
        unreadable: list[str] = []
        cache = _CacheWriter(self._sessions, now)
        for start in range(0, max(1, len(to_fetch)), _CHUNK):
            details = await self._client.get_vulns(
                to_fetch[start : start + _CHUNK], deadline=deadline
            )
            # Before the next chunk, so that a scan that hits the deadline keeps what it has.
            await cache.write(details.records)
            for vuln_id, record in details.records.items():
                keep(vuln_id, record)
            missing += details.missing
            unreadable += details.unreadable

        logger.info(
            "OSV: %d ids, %d from cache, %d fetched, %d unavailable, %d unreadable",
            len(latest),
            len(latest) - len(to_fetch),
            len(to_fetch) - len(missing) - len(unreadable),
            len(missing),
            len(unreadable),
        )
        withdrawn.sort()
        if withdrawn:
            logger.info("OSV: ignoring withdrawn advisories %s", ", ".join(withdrawn))
        skip = set(withdrawn)
        return OsvResult(
            vuln_ids=[[i for i in ids if i not in skip] for ids in ids_per_query],
            records=records,
            unavailable={*missing, *unreadable},
            unreadable=sorted(unreadable),
            withdrawn=withdrawn,
            invalid_withdrawn=sorted(invalid_withdrawn),
        )

    async def _load(self, vuln_ids: Sequence[str]) -> dict[str, OsvVulnerability]:
        async with self._sessions.begin() as session:
            return await VulnCacheRepository(session).get_many(vuln_ids)


class _CacheWriter:
    """Writes the chunks of one scan, each in its own transaction.

    It stops for the rest of the scan once a write fails or too many records were refused, because
    the next chunk would most likely end in the same way.
    """

    def __init__(self, sessions: async_sessionmaker[AsyncSession], now: datetime) -> None:
        self._sessions = sessions
        self._now = now
        self._refused = 0
        self._stopped = False

    async def write(self, records: dict[str, JsonObject]) -> None:
        if self._stopped or not records:
            return
        try:
            async with self._sessions.begin() as session:
                repository = VulnCacheRepository(session, refused=self._refused, now=self._now)
                await repository.upsert_many(records.values())
            self._refused = repository.refused
            self._stopped = repository.gave_up
        except SQLAlchemyError as exc:
            self._stopped = True
            # The type only: a message could quote the advisories.
            sqlstate = getattr(getattr(exc, "orig", None), "sqlstate", None)
            logger.warning(
                "OSV: could not cache %d fetched records, and no more are tried for this scan: "
                "%s (SQLSTATE %s)",
                len(records),
                type(exc).__name__,
                sqlstate,
            )


def _listed(
    dependencies: Sequence[ParsedDependency], refs_per_query: Sequence[Sequence[VulnRef]]
) -> tuple[list[list[str]], dict[str, datetime], dict[str, set[Package]]]:
    """The ids per dependency, and for each id its newest ``modified`` and its packages.

    The caller doesn't keep the refs: 30,000 of them take about 18 MB.
    """
    latest: dict[str, datetime] = {}
    packages: dict[str, set[Package]] = {}
    for dep, refs in zip(dependencies, refs_per_query, strict=True):
        package = (dep.ecosystem, dep.normalized_name)
        for ref in refs:
            if ref.id not in latest or _newer(ref.modified, latest[ref.id]):
                latest[ref.id] = ref.modified
            packages.setdefault(ref.id, set()).add(package)
    return [[ref.id for ref in refs] for refs in refs_per_query], latest, packages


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


def _is_fresh(cached: datetime, listed: datetime, now: datetime) -> bool:
    """Cached copy is usable if it is at least as new as querybatch says.

    Not with a date in the future: it would look newer than every correction until then.
    """
    try:
        return listed <= cached <= now
    except TypeError:  # querybatch gave a timezone-less timestamp: can't tell, refetch
        return False
