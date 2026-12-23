"""problem+json rendering of hostile details, and the catch-all 500 handler (F7)."""

import json
import logging

import httpx
import pytest
from fastapi import FastAPI

from app.core.errors import ManifestParseError, ScanFailedError, problem, problem_response


def _body(content: bytes | memoryview) -> dict[str, object]:
    body: dict[str, object] = json.loads(bytes(content))
    return body


def test_lone_surrogates_and_nul_do_not_break_the_response() -> None:
    body = _body(problem(422, "bad \ud800", "name 'a\udfff\x00é'", scan_id="\ud800").body)
    assert body["title"] == "bad \\ud800"
    assert body["detail"] == "name 'a\\udfff\x00é'"  # only the surrogate is escaped
    assert body["scan_id"] == "\\ud800"


def test_long_details_are_cut() -> None:
    body = _body(problem_response(ManifestParseError("x" * 1_000_000)).body)
    assert body["detail"] == "x" * 1_000 + "..."
    assert _body(problem(422, "t", "x" * 1_000).body)["detail"] == "x" * 1_000


def test_extra_members_are_kept() -> None:
    exc = ScanFailedError("failed", extra={"scan_id": "abc"})
    assert _body(problem_response(exc).body)["scan_id"] == "abc"


async def test_unexpected_error_is_a_generic_problem_with_the_traceback_logged(
    app: FastAPI, caplog: pytest.LogCaptureFixture
) -> None:
    @app.get("/boom")
    async def boom() -> None:
        raise RuntimeError("secret internals \ud800")

    # As behind a real server: the error is re-raised after the response is sent.
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        with caplog.at_level(logging.ERROR):
            resp = await client.get("/boom")
        assert (await client.get("/healthz")).status_code == 200

    assert resp.status_code == 500
    assert resp.headers["content-type"] == "application/problem+json"
    assert resp.json() == {
        "type": "about:blank",
        "title": "Internal error",
        "status": 500,
        "detail": "unexpected internal error",
    }
    [record] = [r for r in caplog.records if r.name == "app.core.errors"]
    assert record.getMessage() == "unhandled error: GET /boom"
    assert record.exc_info
    assert "secret internals" in str(record.exc_info[1])
    assert record.exc_info[2] is not None  # the traceback
