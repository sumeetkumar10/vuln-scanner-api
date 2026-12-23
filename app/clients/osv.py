"""Thin async client for the OSV.dev API.

* ``query_batch``: POST /v1/querybatch (IDs + modified only), with chunking and
  ``next_page_token`` pagination. Stops when more matches are listed than a scan may have.
* ``get_vuln`` / ``get_vulns``: GET /v1/vulns/{id} for full records, bounded concurrency.

A response we can't read never looks like "no vulnerabilities": for querybatch it is an error, and
``get_vulns`` lists the advisory as ``unreadable``.

Every public call runs under one overall ``Deadline`` (``osv_total_timeout`` by
default) covering all its retries, chunks and pages. Callers that make several
calls under a single budget pass the same ``Deadline``.

Caching, withdrawn filtering and alias de-duplication live in the service layer.
"""

import asyncio
import logging
import random
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Annotated, ClassVar
from urllib.parse import quote

import httpx
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError

from app.clients.responses import parse_storable_json, send_limited
from app.clients.retry import Deadline, RetryPolicy, Sleep, send_with_retry
from app.core.config import Settings
from app.core.errors import (
    TooManyFindingsError,
    UnreadableResponseError,
    UpstreamUnavailableError,
)
from app.core.limits import MAX_ADVISORY_ID_LENGTH
from app.core.text import UNSTORABLE, is_storable
from app.core.types import JsonObject

logger = logging.getLogger(__name__)

QUERYBATCH_PATH = "/v1/querybatch"
VULN_PATH = "/v1/vulns/{id}"
_MAX_QUERIES = 1000  # OSV's limit per batch, and that of the osv_batch_size setting


@dataclass(frozen=True, slots=True)
class OsvQuery:
    ecosystem: str
    name: str
    version: str


def _storable(text: str) -> str:
    if not is_storable(text):
        raise ValueError(UNSTORABLE)
    return text


class VulnRef(BaseModel):
    id: Annotated[
        str, Field(min_length=1, max_length=MAX_ADVISORY_ID_LENGTH), AfterValidator(_storable)
    ]
    modified: datetime


class _Matches(BaseModel):
    """An item that lists advisories. Unknown keys are ignored."""

    vulns: Annotated[list[VulnRef], Field(min_length=1)]
    next_page_token: str | None = None


# An item without any advisory must not be read as clean if it has a key we don't know, such as
# ``{"error": ...}`` or ``{"vulns": [], "error": ...}``.
class _EmptyList(BaseModel):
    model_config = ConfigDict(extra="forbid")

    vulns: Annotated[list[VulnRef], Field(max_length=0)]
    next_page_token: str | None = None


class _NoList(BaseModel):
    """``{}``, or only a token: nothing on this page, but the next one must be read."""

    model_config = ConfigDict(extra="forbid")

    vulns: ClassVar[list[VulnRef]] = []
    # Empty only if the key is missing: the default isn't validated.
    next_page_token: Annotated[str, Field(min_length=1)] = ""


type _BatchResult = _Matches | _EmptyList | _NoList


class _BatchResponse(BaseModel):
    # The limit is there so that a huge list of tiny items isn't turned into objects.
    results: Annotated[list[_BatchResult], Field(max_length=_MAX_QUERIES)]


@dataclass(slots=True)
class VulnDetails:
    records: dict[str, JsonObject] = field(default_factory=dict)
    # IDs listed by querybatch whose detail lookup returned 404. The service keeps
    # these as findings with UNKNOWN severity ("details unavailable"), never drops them.
    missing: list[str] = field(default_factory=list)
    # IDs whose details we can't read or store. Kept as findings in the same way.
    unreadable: list[str] = field(default_factory=list)


class OsvClient:
    def __init__(
        self,
        http: httpx.AsyncClient,
        settings: Settings,
        *,
        sleep: Sleep = asyncio.sleep,
        rand: Callable[[], float] = random.random,
    ) -> None:
        self._http = http
        self._settings = settings
        self._sleep = sleep
        self._rand = rand
        self._policy = RetryPolicy(
            max_retries=settings.osv_max_retries,
            backoff_base=settings.osv_backoff_base,
            backoff_max=settings.osv_backoff_max,
            retry_after_max=settings.osv_retry_after_max,
        )
        self._headers = {"User-Agent": settings.osv_user_agent}

    @property
    def http(self) -> httpx.AsyncClient:
        """The shared HTTP client (the app's single lifespan client)."""
        return self._http

    def new_deadline(self) -> Deadline:
        return Deadline(self._settings.osv_total_timeout)

    # ------------------------------------------------------------------ querybatch

    async def query_batch(
        self, queries: Sequence[OsvQuery], *, deadline: Deadline | None = None
    ) -> list[list[VulnRef]]:
        """Return the vulnerabilities for each query, in query order, across all pages.

        Raises ``TooManyFindingsError`` as soon as there are more than
        ``max_advisory_matches_per_scan`` in total, so later chunks and pages aren't requested.
        """
        if not queries:
            return []
        deadline = deadline or self.new_deadline()
        async with deadline.enforce("OSV querybatch"):
            return await self._query_all_pages(queries, deadline)

    async def _query_all_pages(
        self, queries: Sequence[OsvQuery], deadline: Deadline
    ) -> list[list[VulnRef]]:
        found: list[dict[str, VulnRef]] = [{} for _ in queries]
        seen_tokens: list[set[str]] = [set() for _ in queries]
        pending: list[tuple[int, str | None]] = [(i, None) for i in range(len(queries))]
        size = self._settings.osv_batch_size
        max_matches = self._settings.max_advisory_matches_per_scan
        matches = 0
        rounds = 0
        while pending:
            rounds += 1
            if rounds > self._settings.osv_max_pages:
                raise UpstreamUnavailableError(
                    f"OSV querybatch: still paginating after {self._settings.osv_max_pages} pages"
                )
            next_pending: list[tuple[int, str | None]] = []
            for start in range(0, len(pending), size):
                chunk = pending[start : start + size]
                results = await self._post_batch(
                    [_query_body(queries[i], token) for i, token in chunk], deadline
                )
                for (index, _), result in zip(chunk, results, strict=True):
                    refs = found[index]
                    matches -= len(refs)
                    for ref in result.vulns:
                        refs.setdefault(ref.id, ref)
                    matches += len(refs)
                    if matches > max_matches:
                        raise TooManyFindingsError(
                            f"OSV lists more than {max_matches} matches between the packages and "
                            "its advisories, so the scan was stopped; split the manifest into "
                            "smaller ones"
                        )
                    token = result.next_page_token
                    if token:
                        if token in seen_tokens[index]:
                            raise UpstreamUnavailableError(
                                "OSV querybatch: repeated next_page_token"
                            )
                        seen_tokens[index].add(token)
                        next_pending.append((index, token))
            pending = next_pending
        return [list(refs.values()) for refs in found]

    async def _post_batch(self, bodies: list[JsonObject], deadline: Deadline) -> list[_BatchResult]:
        response = await send_with_retry(
            lambda: send_limited(
                self._http,
                "POST",
                QUERYBATCH_PATH,
                what="OSV querybatch",
                max_bytes=self._settings.osv_max_batch_bytes,
                headers=self._headers,
                json={"queries": bodies},
            ),
            policy=self._policy,
            deadline=deadline,
            what="OSV querybatch",
            sleep=self._sleep,
            rand=self._rand,
        )
        _raise_for_status(response, "OSV querybatch")
        try:
            parsed = _BatchResponse.model_validate_json(response.content)
        except ValidationError as exc:
            raise UnreadableResponseError(
                f"OSV querybatch: unexpected response ({exc.error_count()} validation errors)"
            ) from None
        if len(parsed.results) != len(bodies):
            raise UnreadableResponseError(
                f"OSV querybatch: {len(parsed.results)} results for {len(bodies)} queries"
            )
        return parsed.results

    # ------------------------------------------------------------------ details

    async def get_vuln(
        self, vuln_id: str, *, deadline: Deadline | None = None
    ) -> JsonObject | None:
        """Full OSV record, or None if OSV returns 404 for this ID.

        Raises ``UnreadableResponseError`` if the record can't be read or stored.
        """
        deadline = deadline or self.new_deadline()
        async with deadline.enforce(f"OSV vuln {vuln_id}"):
            return await self._get_vuln(vuln_id, deadline)

    async def get_vulns(
        self, vuln_ids: Sequence[str], *, deadline: Deadline | None = None
    ) -> VulnDetails:
        """Fetch many records with at most ``osv_detail_concurrency`` requests in flight.

        An unreadable record doesn't affect the others. HTTP errors and timeouts fail the call.
        """
        unique = list(dict.fromkeys(vuln_ids))
        details = VulnDetails()
        if not unique:
            return details
        deadline = deadline or self.new_deadline()
        semaphore = asyncio.Semaphore(self._settings.osv_detail_concurrency)

        async def fetch(vuln_id: str) -> JsonObject | str | None:
            """The record, None for a 404, or why it is unreadable.

            Not the exception itself: its traceback would keep the whole response in memory.
            """
            async with semaphore:
                try:
                    return await self._get_vuln(vuln_id, deadline)
                except UnreadableResponseError as exc:
                    return exc.detail

        try:
            async with deadline.enforce("OSV vuln details"), asyncio.TaskGroup() as group:
                tasks = {vuln_id: group.create_task(fetch(vuln_id)) for vuln_id in unique}
        except* UpstreamUnavailableError as group_error:
            # One failed lookup cancels the rest; surface it as a plain 502.
            raise group_error.exceptions[0] from None
        for vuln_id, task in tasks.items():
            record = task.result()
            if record is None:
                details.missing.append(vuln_id)
            elif isinstance(record, str):
                logger.warning("advisory kept as unknown: %s", record)
                details.unreadable.append(vuln_id)
            else:
                details.records[vuln_id] = record
        return details

    async def _get_vuln(self, vuln_id: str, deadline: Deadline) -> JsonObject | None:
        what = f"OSV vuln {vuln_id}"
        path = VULN_PATH.format(id=quote(vuln_id, safe=""))
        response = await send_with_retry(
            lambda: send_limited(
                self._http,
                "GET",
                path,
                what=what,
                max_bytes=self._settings.osv_max_advisory_bytes,
                headers=self._headers,
            ),
            policy=self._policy,
            deadline=deadline,
            what=what,
            sleep=self._sleep,
            rand=self._rand,
        )
        if response.status_code == 404:
            return None
        _raise_for_status(response, what)
        record = parse_storable_json(response.content, what)
        if not (
            isinstance(record, dict)
            and isinstance(record.get("id"), str)
            and isinstance(record.get("modified"), str)
        ):
            raise UnreadableResponseError(f"{what}: record lacks 'id' or 'modified'")
        if record["id"] != vuln_id:
            raise UnreadableResponseError(f"{what}: record has a different id")
        return record


def _query_body(query: OsvQuery, page_token: str | None) -> JsonObject:
    body: JsonObject = {
        "package": {"name": query.name, "ecosystem": query.ecosystem},
        "version": query.version,
    }
    if page_token:
        body["page_token"] = page_token
    return body


def _raise_for_status(response: httpx.Response, what: str) -> None:
    """Non-retryable failure: report status only, never the upstream body."""
    if response.is_success:
        return
    raise UpstreamUnavailableError(f"{what}: HTTP {response.status_code}")
