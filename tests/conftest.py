from collections.abc import AsyncIterator, Iterator

import httpx
import pytest
import respx
from fastapi import FastAPI
from hypothesis import HealthCheck
from hypothesis import settings as hypothesis_settings

from app.core.config import Settings
from app.main import create_app

OSV_TEST_BASE_URL = "https://osv.test"

# Property tests. "ci", the default, has a fixed seed and no time limits, so the same command on the
# same code always tries the same examples. (Hypothesis also uses constants from the app modules
# that are loaded, so running one file alone tries others than the full suite.) "long" tries many
# random ones and saves failures in .hypothesis/; choose it with --hypothesis-profile=long.
hypothesis_settings.register_profile(
    "ci",
    max_examples=100,
    derandomize=True,
    database=None,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
hypothesis_settings.register_profile(
    "long",
    max_examples=10_000,
    derandomize=False,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
hypothesis_settings.load_profile("ci")


@pytest.fixture(autouse=True)
def respx_mock() -> Iterator[respx.MockRouter]:
    """Block all real outbound HTTP: any request without a matching route fails the test."""
    with respx.mock(assert_all_mocked=True, assert_all_called=False) as router:
        yield router


@pytest.fixture
def settings() -> Settings:
    return Settings(
        osv_base_url=OSV_TEST_BASE_URL,
        osv_backoff_base=0,
        osv_backoff_max=0,
        _env_file=None,
    )


@pytest.fixture
def app(settings: Settings) -> FastAPI:
    return create_app(settings)


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
        yield c
