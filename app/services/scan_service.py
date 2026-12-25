"""Scan orchestration: parse → limit → save pending → OSV → findings → save completed.

Transactions (this service owns the scan's; OsvService owns its cache transactions):

* tx A: the scan is inserted as ``pending`` with its dependencies, and committed;
* no transaction is held while OSV is queried;
* tx B: findings, counts, warnings and ``completed`` are saved together, and the report
  is built from the rows re-read from the database (so POST equals a later GET);
* the findings and the report are calculated in worker threads, so other requests are
  served meanwhile;
* on any failure after tx A, a new transaction marks the scan ``failed``; on
  cancellation this runs under ``asyncio.shield`` so it still finishes.
"""

import asyncio
import hashlib
import logging
import uuid
from collections.abc import Sequence
from pathlib import PurePosixPath, PureWindowsPath

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings
from app.core.errors import (
    AppError,
    InvalidUploadError,
    NotFoundError,
    PayloadTooLargeError,
    ScanFailedError,
    TooManyFindingsError,
)
from app.core.logging import traceback_without_messages
from app.core.text import UNSTORABLE, is_storable
from app.core.types import ScanStatus, Severity
from app.db.models import Finding, Scan, ScanDependency
from app.parsers.base import ParsedDependency, ParsedManifest, PinStatus
from app.parsers.registry import ParserRegistry, build_default_registry
from app.repositories.scan_repository import ScanRepository
from app.schemas.scan import ScanReport
from app.services.findings import (
    FindingData,
    candidate_from_record,
    candidate_unavailable,
    collect_warnings,
    dedupe_by_alias,
    summarize,
)
from app.services.osv_service import OsvResult, OsvService
from app.services.report import build_report

logger = logging.getLogger(__name__)

CANCELLED = "cancelled"
INTERNAL_ERROR = "internal error"
MAX_FILENAME_LENGTH = 255  # the longest file name on common file systems

type DependencyKey = tuple[str, str | None]


class ScanService:
    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        osv: OsvService,
        settings: Settings,
        registry: ParserRegistry | None = None,
    ) -> None:
        self._sessions = sessions
        self._osv = osv
        self._settings = settings
        self._registry = registry or build_default_registry(settings.parse_limits)

    @property
    def osv(self) -> OsvService:
        return self._osv

    # ------------------------------------------------------------------ create

    async def create_scan(
        self, content: bytes, *, filename: str, format_name: str | None = None
    ) -> ScanReport:
        filename = _basename(filename)
        _check_filename(filename)
        # In a thread, so that other requests are served meanwhile. The input limits are what bounds
        # the work: a cancelled request doesn't stop the thread.
        manifest = await asyncio.to_thread(
            self._registry.parse, content, filename=filename or None, format_name=format_name
        )
        limit = self._settings.max_dependencies_per_scan
        if len(manifest.dependencies) > limit:
            raise PayloadTooLargeError(
                f"manifest has {len(manifest.dependencies)} dependencies after deduplication; "
                f"the limit is {limit}"
            )

        content_sha256 = hashlib.sha256(content).hexdigest()
        del content  # up to 2 MiB per scan, not needed while waiting on OSV

        scan_id = uuid.uuid4()
        warnings = self._warnings(manifest)
        async with self._sessions.begin() as session:  # tx A
            await ScanRepository(session).add(
                _pending_scan(scan_id, filename, content_sha256, manifest, warnings)
            )

        try:
            return await self._complete(scan_id, manifest)
        except asyncio.CancelledError:
            # The request task was cancelled. A client disconnect doesn't do that: the scan runs
            # on. uvicorn does when its graceful shutdown times out, but then the process usually
            # exits before this update is saved, and the scan stays pending. Shield the update so
            # a second cancellation can't interrupt it, then let the cancellation through.
            await asyncio.shield(self._mark_failed(scan_id, CANCELLED))
            raise
        except AppError as exc:
            await self._mark_failed(scan_id, exc.detail)
            exc.extra.setdefault("scan_id", str(scan_id))
            raise
        except Exception as exc:
            logger.error("scan %s failed\n%s", scan_id, traceback_without_messages(exc))
            await self._mark_failed(scan_id, INTERNAL_ERROR)
            raise ScanFailedError(
                "internal error while scanning; the scan was saved as failed",
                extra={"scan_id": str(scan_id)},
            ) from exc

    async def _complete(self, scan_id: uuid.UUID, manifest: ParsedManifest) -> ScanReport:
        pinned = [d for d in manifest.dependencies if d.pin_status is PinStatus.PINNED]
        osv = await self._osv.find_vulns(pinned)
        by_key = await asyncio.to_thread(
            _findings_by_dependency, pinned, osv, self._settings.max_findings_per_scan
        )

        osv.records.clear()  # not needed while the findings are saved, which takes memory too

        ordered = [f for dep in pinned for f in by_key[_key(dep)]]
        warnings = self._warnings(manifest, ordered, osv)
        counts = summarize(
            total_packages=len(manifest.dependencies),
            unverifiable_packages=len(manifest.dependencies) - len(pinned),
            findings_per_package=by_key.values(),
        )

        async with self._sessions.begin() as session:  # tx B
            repo = ScanRepository(session)
            scan = await repo.get_with_findings(scan_id)
            if scan is None:  # pragma: no cover - inserted and committed in tx A
                raise RuntimeError(f"scan {scan_id} vanished")
            for dep in scan.dependencies:
                dep.findings = [
                    _finding_row(f) for f in by_key.get((dep.normalized_name, dep.version), [])
                ]
            scan.warnings = warnings
            scan.vulnerable_packages = counts.vulnerable_packages
            scan.critical_count = counts.by_severity[Severity.CRITICAL]
            scan.high_count = counts.by_severity[Severity.HIGH]
            scan.medium_count = counts.by_severity[Severity.MEDIUM]
            scan.low_count = counts.by_severity[Severity.LOW]
            scan.none_count = counts.by_severity[Severity.NONE]
            scan.unknown_count = counts.by_severity[Severity.UNKNOWN]
            saved = await repo.complete(scan)
            # Still in the transaction, so a failed or cancelled report also undoes `completed`.
            return await self._report(saved)

    async def _report(self, scan: Scan) -> ScanReport:
        """The caller must not use the session meanwhile: ORM objects aren't thread-safe."""
        return await asyncio.to_thread(build_report, scan, self._settings.osv_vuln_url_template)

    def _warnings(
        self,
        manifest: ParsedManifest,
        findings: Sequence[FindingData] = (),
        osv: OsvResult | None = None,
    ) -> list[str]:
        osv = osv or OsvResult()
        return collect_warnings(
            manifest.warnings,
            findings,
            osv.withdrawn,
            invalid_withdrawn=osv.invalid_withdrawn,
            unreadable=osv.unreadable,
            omitted=manifest.omitted_warnings,
            limit=self._settings.max_warnings_per_scan,
        )

    async def _mark_failed(self, scan_id: uuid.UUID, reason: str) -> None:
        try:
            async with self._sessions.begin() as session:
                await ScanRepository(session).mark_failed(scan_id, reason)
        except Exception as exc:
            # Never mask the original error; the scan stays pending.
            logger.error(
                "could not mark scan %s as failed\n%s", scan_id, traceback_without_messages(exc)
            )

    # ------------------------------------------------------------------ read

    async def get_scan(self, scan_id: uuid.UUID) -> ScanReport:
        async with self._sessions() as session:
            scan = await ScanRepository(session).get_with_findings(scan_id)
        if scan is None:
            raise NotFoundError(f"scan {scan_id} not found")
        return await self._report(scan)


# ---------------------------------------------------------------------- helpers


def _key(dep: ParsedDependency) -> DependencyKey:
    return (dep.normalized_name, dep.version)


def _basename(filename: str) -> str:
    """Strip any client-side directory (browsers may send ``C:\\path\\file``)."""
    return PureWindowsPath(PurePosixPath(filename).name).name


def _check_filename(filename: str) -> None:
    """Reject rather than clean: the report must show the name that was sent, and the name also
    decides the format. No real file has such a name.
    """
    if len(filename) > MAX_FILENAME_LENGTH:
        raise InvalidUploadError(f"file name is longer than {MAX_FILENAME_LENGTH} characters")
    if not is_storable(filename):
        raise InvalidUploadError(f"file name {UNSTORABLE}")


def _pending_scan(
    scan_id: uuid.UUID,
    filename: str,
    content_sha256: str,
    manifest: ParsedManifest,
    warnings: list[str],
) -> Scan:
    deps = manifest.dependencies
    pinned = sum(1 for d in deps if d.pin_status is PinStatus.PINNED)
    return Scan(
        id=scan_id,
        filename=filename,
        format=manifest.format_name,
        ecosystem=manifest.ecosystem.value,
        status=ScanStatus.PENDING,
        content_sha256=content_sha256,
        warnings=warnings,
        total_packages=len(deps),
        unverifiable_packages=len(deps) - pinned,
        dependencies=[
            ScanDependency(
                name=d.name,
                normalized_name=d.normalized_name,
                version=d.version,
                raw_spec=d.raw_spec,
                pin_status=d.pin_status,
                unverifiable_reason=d.unverifiable_reason,
                is_dev=d.is_dev,
            )
            for d in deps
        ],
    )


def _findings_by_dependency(
    pinned: Sequence[ParsedDependency], osv: OsvResult, limit: int
) -> dict[DependencyKey, list[FindingData]]:
    result: dict[DependencyKey, list[FindingData]] = {}
    total = 0
    for dep, vuln_ids in zip(pinned, osv.vuln_ids, strict=True):
        if dep.version is None:  # only pinned dependencies are sent to OSV
            raise RuntimeError(f"unpinned dependency {dep.name!r} in OSV results")
        candidates = [
            candidate_from_record(
                vid, osv.records[vid], dep.ecosystem, dep.normalized_name, dep.version
            )
            if vid in osv.records
            # 404 or unreadable details, or (defensively) no record for another reason: UNKNOWN.
            else candidate_unavailable(vid)
            for vid in vuln_ids
        ]
        findings = dedupe_by_alias(candidates, dep.ecosystem, dep.normalized_name, dep.version)
        total += len(findings)
        if total > limit:
            raise TooManyFindingsError(
                f"the scan has more than {limit} findings, so it was stopped and none are "
                "reported; split the manifest into smaller ones"
            )
        result[_key(dep)] = findings
    return result


def _finding_row(finding: FindingData) -> Finding:
    return Finding(
        vuln_id=finding.vuln_id,
        aliases=list(finding.aliases),
        summary=finding.summary,
        severity=finding.severity.severity,
        cvss_score=finding.severity.score,
        cvss_vector=finding.severity.vector,
        cvss_version=finding.severity.version,
        severity_source=finding.severity.source,
        fixed_versions=list(finding.fix.fixed),
        last_affected=list(finding.fix.last_affected),
        recommended_fix=finding.fix.recommended_fix,
        fix_available=finding.fix.fix_available,
    )
