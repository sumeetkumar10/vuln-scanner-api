import asyncio
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

import httpx
import pytest

from app.clients.retry import (
    Deadline,
    RetryPolicy,
    backoff_delay,
    parse_retry_after,
    send_with_retry,
)
from app.core.errors import UpstreamUnavailableError
from tests.unit.clients.conftest import FakeSleep

POLICY = RetryPolicy(max_retries=3, backoff_base=0.5, backoff_max=4.0, retry_after_max=30.0)
NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, None),
        ("2", 2.0),
        (" 0 ", 0.0),
        ("Sun, 20 Dec 2026 12:00:05 GMT", 5.0),
        ("Sun, 20 Dec 2026 11:59:00 GMT", 0.0),  # in the past
        ("Sun, 20 Dec 2026 12:00:05 -0000", 5.0),  # no zone info: treated as UTC
        ("soon", None),
        ("-1", None),
    ],
)
def test_parse_retry_after(value: str | None, expected: float | None) -> None:
    assert parse_retry_after(value, now=NOW) == expected


@pytest.mark.parametrize(
    ("attempt", "upper"),
    [(0, 0.5), (1, 1.0), (2, 2.0), (3, 4.0), (10, 4.0)],
)
def test_backoff_full_jitter_bounds(attempt: int, upper: float) -> None:
    assert backoff_delay(attempt, POLICY, lambda: 0.0) == 0.0
    assert backoff_delay(attempt, POLICY, lambda: 1.0) == upper
    assert backoff_delay(attempt, POLICY, lambda: 0.5) == upper / 2


def _sequence(
    *items: httpx.Response | Exception,
) -> tuple[list[int], Callable[[], Awaitable[httpx.Response]]]:
    calls: list[int] = []
    queue = list(items)

    async def send() -> httpx.Response:
        calls.append(1)
        item = queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    return calls, send


async def test_returns_first_non_retryable_response(fake_sleep: FakeSleep) -> None:
    calls, send = _sequence(httpx.Response(503), httpx.Response(500), httpx.Response(200))
    resp = await send_with_retry(
        send,
        policy=POLICY,
        deadline=Deadline(60),
        what="t",
        sleep=fake_sleep,
        rand=lambda: 1.0,
    )
    assert resp.status_code == 200
    assert len(calls) == 3
    assert fake_sleep.delays == [0.5, 1.0]


@pytest.mark.parametrize("status", [400, 401, 403, 404, 422])
async def test_other_4xx_returned_without_retry(fake_sleep: FakeSleep, status: int) -> None:
    calls, send = _sequence(httpx.Response(status))
    resp = await send_with_retry(
        send,
        policy=POLICY,
        deadline=Deadline(60),
        what="t",
        sleep=fake_sleep,
    )
    assert resp.status_code == status
    assert len(calls) == 1
    assert fake_sleep.delays == []


@pytest.mark.parametrize(
    "exc",
    [
        httpx.ConnectError("refused"),
        httpx.ReadTimeout("slow"),
        httpx.WriteTimeout("slow"),
        httpx.PoolTimeout("busy"),
        httpx.ReadError("reset"),
        httpx.RemoteProtocolError("bad"),
    ],
)
async def test_transport_errors_are_retried(fake_sleep: FakeSleep, exc: Exception) -> None:
    calls, send = _sequence(exc, httpx.Response(200))
    resp = await send_with_retry(
        send,
        policy=POLICY,
        deadline=Deadline(60),
        what="t",
        sleep=fake_sleep,
    )
    assert resp.status_code == 200
    assert len(calls) == 2


async def test_exhausted_retries_raise(fake_sleep: FakeSleep) -> None:
    calls, send = _sequence(*[httpx.ReadTimeout("slow") for _ in range(4)])
    with pytest.raises(UpstreamUnavailableError, match=r"t: ReadTimeout after 4 attempt\(s\)"):
        await send_with_retry(
            send,
            policy=POLICY,
            deadline=Deadline(60),
            what="t",
            sleep=fake_sleep,
        )
    assert len(calls) == 4
    assert len(fake_sleep.delays) == 3


async def test_zero_retries(fake_sleep: FakeSleep) -> None:
    policy = RetryPolicy(max_retries=0, backoff_base=1, backoff_max=1, retry_after_max=1)
    _, send = _sequence(httpx.Response(502))
    with pytest.raises(UpstreamUnavailableError, match=r"HTTP 502 after 1 attempt\(s\)"):
        await send_with_retry(
            send,
            policy=policy,
            deadline=Deadline(60),
            what="t",
            sleep=fake_sleep,
        )


async def test_retry_after_overrides_backoff(fake_sleep: FakeSleep) -> None:
    _, send = _sequence(httpx.Response(429, headers={"Retry-After": "2"}), httpx.Response(200))
    await send_with_retry(
        send,
        policy=POLICY,
        deadline=Deadline(60),
        what="t",
        sleep=fake_sleep,
        rand=lambda: 1.0,
    )
    assert fake_sleep.delays == [2.0]


async def test_retry_after_above_cap_fails_fast(fake_sleep: FakeSleep) -> None:
    calls, send = _sequence(httpx.Response(429, headers={"Retry-After": "31"}))
    with pytest.raises(UpstreamUnavailableError, match="Retry-After 31s exceeds the 30s limit"):
        await send_with_retry(
            send,
            policy=POLICY,
            deadline=Deadline(60),
            what="t",
            sleep=fake_sleep,
        )
    assert len(calls) == 1
    assert fake_sleep.delays == []


async def test_delay_past_deadline_fails_fast(fake_sleep: FakeSleep) -> None:
    _, send = _sequence(httpx.Response(503, headers={"Retry-After": "10"}))
    with pytest.raises(UpstreamUnavailableError, match="would pass the 5s overall deadline"):
        await send_with_retry(
            send,
            policy=POLICY,
            deadline=Deadline(5),
            what="t",
            sleep=fake_sleep,
        )
    assert fake_sleep.delays == []


async def test_deadline_enforce_converts_timeout() -> None:
    deadline = Deadline(0.01)
    with pytest.raises(
        UpstreamUnavailableError, match=r"x: no complete response within the 0\.01s"
    ):
        async with deadline.enforce("x"):
            await asyncio.sleep(1)
    assert deadline.remaining() == 0.0
