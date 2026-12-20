import asyncio
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest

from app.clients.osv import OsvClient
from app.core.config import Settings
from tests.conftest import OSV_TEST_BASE_URL


class FakeSleep:
    """Records requested delays instead of waiting."""

    def __init__(self) -> None:
        self.delays: list[float] = []

    async def __call__(self, delay: float) -> None:
        self.delays.append(delay)
        await asyncio.sleep(0)


@pytest.fixture
def fake_sleep() -> FakeSleep:
    return FakeSleep()


@pytest.fixture
async def http() -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(base_url=OSV_TEST_BASE_URL) as client:
        yield client


@pytest.fixture
def osv(http: httpx.AsyncClient, settings: Settings, fake_sleep: FakeSleep) -> OsvClient:
    return OsvClient(http, settings, sleep=fake_sleep, rand=lambda: 1.0)


# Any: overrides are Settings fields of mixed types; Settings.model_validate checks them.
def make_osv(http: httpx.AsyncClient, fake_sleep: FakeSleep, **overrides: Any) -> OsvClient:
    base = Settings(
        _env_file=None,
        osv_base_url=OSV_TEST_BASE_URL,
        osv_backoff_base=0.0,
        osv_backoff_max=0.0,
    )
    settings = Settings.model_validate({**base.model_dump(), **overrides})
    return OsvClient(http, settings, sleep=fake_sleep, rand=lambda: 1.0)
