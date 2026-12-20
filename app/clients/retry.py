"""Retry with exponential backoff and full jitter, bounded by an overall deadline.

Not tied to OSV: ``send_with_retry`` takes any coroutine factory producing an
``httpx.Response``. Retryable responses (429/5xx) and transport errors are retried;
any other response, success or not, is returned to the caller to interpret.
"""

import asyncio
import logging
import random
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

import httpx

from app.core.errors import UpstreamUnavailableError

logger = logging.getLogger(__name__)

RETRYABLE_STATUSES = frozenset({429, 500, 502, 503, 504})
RETRYABLE_EXCEPTIONS: tuple[type[Exception], ...] = (
    httpx.TimeoutException,  # connect / read / write / pool timeouts
    httpx.NetworkError,  # connect / read / write / close errors
    httpx.RemoteProtocolError,
)

Sleep = Callable[[float], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    max_retries: int
    backoff_base: float
    backoff_max: float
    retry_after_max: float


class Deadline:
    """An absolute point on the event loop clock that a whole operation must finish by."""

    def __init__(self, seconds: float) -> None:
        self.seconds = seconds
        self.when = asyncio.get_running_loop().time() + seconds

    def remaining(self) -> float:
        return max(0.0, self.when - asyncio.get_running_loop().time())

    @asynccontextmanager
    async def enforce(self, what: str) -> AsyncIterator[None]:
        """Cancel the enclosed work when the deadline passes and report it as upstream failure."""
        try:
            async with asyncio.timeout_at(self.when):
                yield
        except TimeoutError:
            raise UpstreamUnavailableError(
                f"{what}: no complete response within the {self.seconds:g}s overall deadline"
            ) from None


def parse_retry_after(value: str | None, *, now: datetime | None = None) -> float | None:
    """Seconds to wait per a Retry-After header (delta-seconds or HTTP-date); None if unusable."""
    if value is None:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return max(0.0, (when - (now or datetime.now(UTC))).total_seconds())


def backoff_delay(attempt: int, policy: RetryPolicy, rand: Callable[[], float]) -> float:
    """Full jitter: uniform in [0, min(backoff_max, base * 2**attempt)]."""
    return rand() * min(policy.backoff_max, policy.backoff_base * 2**attempt)


async def send_with_retry(
    send: Callable[[], Awaitable[httpx.Response]],
    *,
    policy: RetryPolicy,
    deadline: Deadline,
    what: str,
    sleep: Sleep = asyncio.sleep,
    rand: Callable[[], float] = random.random,
) -> httpx.Response:
    attempt = 0
    while True:
        response: httpx.Response | None = None
        try:
            response = await send()
        except RETRYABLE_EXCEPTIONS as exc:
            cause = type(exc).__name__
        else:
            if response.status_code not in RETRYABLE_STATUSES:
                return response
            cause = f"HTTP {response.status_code}"

        if attempt >= policy.max_retries:
            raise UpstreamUnavailableError(f"{what}: {cause} after {attempt + 1} attempt(s)")

        delay = backoff_delay(attempt, policy, rand)
        if response is not None:
            retry_after = parse_retry_after(response.headers.get("Retry-After"))
            if retry_after is not None:
                if retry_after > policy.retry_after_max:
                    raise UpstreamUnavailableError(
                        f"{what}: {cause}, Retry-After {retry_after:g}s exceeds "
                        f"the {policy.retry_after_max:g}s limit"
                    )
                delay = retry_after
        if delay >= deadline.remaining():
            raise UpstreamUnavailableError(
                f"{what}: {cause}; retrying in {delay:.2f}s would pass the "
                f"{deadline.seconds:g}s overall deadline"
            )

        attempt += 1
        logger.warning(
            "%s failed (%s); retry %d/%d in %.2fs", what, cause, attempt, policy.max_retries, delay
        )
        await sleep(delay)
