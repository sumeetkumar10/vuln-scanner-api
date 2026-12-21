from collections.abc import Awaitable, Callable

import httpx
import pytest
import respx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.core.config import Settings
from app.core.errors import (
    NotFoundError,
    PayloadTooLargeError,
    _app_error_handler,
    _http_error_handler,
    _validation_error_handler,
)


async def test_healthz(client: httpx.AsyncClient) -> None:
    resp = await client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


async def test_app_error_rendered_as_problem_json(app: FastAPI, client: httpx.AsyncClient) -> None:
    @app.get("/boom")
    async def boom() -> None:
        raise NotFoundError("scan 123 not found")

    resp = await client.get("/boom")
    assert resp.status_code == 404
    assert resp.headers["content-type"] == "application/problem+json"
    assert resp.json() == {
        "type": "about:blank",
        "title": "Not found",
        "status": 404,
        "detail": "scan 123 not found",
    }


def test_payload_too_large_status() -> None:
    assert PayloadTooLargeError("x").status_code == 413


def test_settings_defaults() -> None:
    s = Settings(_env_file=None)
    assert s.max_dependencies_per_scan == 5000
    assert s.osv_batch_size == 1000


def test_settings_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MAX_DEPENDENCIES_PER_SCAN", "10")
    assert Settings(_env_file=None).max_dependencies_per_scan == 10


async def test_unmocked_outbound_request_is_blocked() -> None:
    async with httpx.AsyncClient() as c:
        with pytest.raises(respx.models.AllMockedAssertionError):
            await c.get("https://api.osv.dev/v1/vulns/GHSA-xxxx")


@pytest.mark.parametrize(
    "handler", [_app_error_handler, _validation_error_handler, _http_error_handler]
)
async def test_handlers_reject_unexpected_exception_types(
    handler: Callable[[Request, Exception], Awaitable[JSONResponse]],
) -> None:
    # Explicit checks, not asserts, so they also hold under `python -O`.
    with pytest.raises(TypeError, match="unexpected exception type ValueError"):
        await handler(Request({"type": "http"}), ValueError("x"))
