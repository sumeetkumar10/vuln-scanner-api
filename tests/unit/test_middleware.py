"""BodySizeLimitMiddleware: Content-Length check and byte counting for chunked bodies."""

from collections.abc import AsyncIterator

import httpx
import pytest
from fastapi import FastAPI, File, UploadFile
from starlette.types import Message, Receive, Scope, Send

from app.api.middleware import BodySizeLimitMiddleware, _BodyTooLargeError
from app.core.errors import register_exception_handlers

LIMIT = 100
PROBLEM = "application/problem+json"


async def echo_length(scope: Scope, receive: Receive, send: Send) -> None:
    """Reads the whole body, then answers 200 with its length."""
    size = 0
    while True:
        message = await receive()
        size += len(message.get("body", b""))
        if not message.get("more_body", False):
            break
    body = str(size).encode()
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": body})


def _client(app: object) -> httpx.AsyncClient:
    wrapped = BodySizeLimitMiddleware(app, max_bytes=LIMIT)  # type: ignore[arg-type]  # test ASGI callables
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=wrapped), base_url="http://t")


class Chunks:
    """Async chunked body that records how many chunks were consumed."""

    def __init__(self, sizes: list[int]) -> None:
        self.sizes = sizes
        self.consumed = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for size in self.sizes:
            self.consumed += 1
            yield b"x" * size


@pytest.mark.parametrize("size", [0, LIMIT - 1, LIMIT])
async def test_content_length_up_to_the_limit_passes(size: int) -> None:
    async with _client(echo_length) as client:
        resp = await client.post("/", content=b"x" * size)
    assert resp.status_code == 200
    assert resp.text == str(size)


async def test_content_length_over_the_limit_is_413_without_reading() -> None:
    async def never_called(scope: Scope, receive: Receive, send: Send) -> None:
        raise AssertionError("app must not run")

    async with _client(never_called) as client:
        resp = await client.post("/", content=b"x" * (LIMIT + 1))
    assert resp.status_code == 413
    assert resp.headers["content-type"] == PROBLEM
    assert resp.headers["connection"] == "close"
    assert resp.json()["detail"] == f"request body is {LIMIT + 1} bytes; the limit is {LIMIT} bytes"


@pytest.mark.parametrize("sizes", [[LIMIT], [30, 30, 40], [1] * LIMIT])
async def test_chunked_body_up_to_the_limit_passes(sizes: list[int]) -> None:
    body = Chunks(sizes)
    async with _client(echo_length) as client:
        resp = await client.post("/", content=body)
    assert "content-length" not in resp.request.headers
    assert resp.status_code == 200
    assert resp.text == str(LIMIT)


async def test_chunked_body_over_the_limit_stops_reading_and_is_413() -> None:
    body = Chunks([40, 40, 40, 40, 40])  # passes the limit in the third chunk
    async with _client(echo_length) as client:
        resp = await client.post("/", content=body)
    assert resp.status_code == 413
    assert resp.headers["content-type"] == PROBLEM
    assert resp.headers["connection"] == "close"
    assert resp.json() == {
        "type": "about:blank",
        "title": "Payload too large",
        "status": 413,
        "detail": f"request body is larger than the limit of {LIMIT} bytes",
    }
    assert body.consumed == 3  # the rest was never read


async def test_bytes_are_counted_even_with_a_content_length() -> None:
    """A Content-Length that understates the body doesn't get past the count."""

    chunks = [
        {"type": "http.request", "body": b"x" * 60, "more_body": True},
        {"type": "http.request", "body": b"x" * 60, "more_body": False},
    ]
    sent: list[Message] = []

    async def receive() -> Message:
        return chunks.pop(0)

    async def send(message: Message) -> None:
        sent.append(message)

    scope: Scope = {
        "type": "http",
        "method": "POST",
        "path": "/",
        "headers": [(b"content-length", b"10")],
    }
    await BodySizeLimitMiddleware(echo_length, max_bytes=LIMIT)(scope, receive, send)
    assert sent[0]["status"] == 413


async def test_app_error_response_from_the_aborted_read_is_replaced() -> None:
    """FastAPI wraps errors while reading the body in a 400; the client gets 413."""
    app = FastAPI()
    register_exception_handlers(app)

    @app.post("/upload")
    async def upload(file: UploadFile = File()) -> dict[str, int]:
        raise AssertionError("route must not run")

    boundary = "zzz"
    payload = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="a"\r\n\r\n'
        + "x" * 500
        + f"\r\n--{boundary}--\r\n"
    ).encode()

    async def chunks() -> AsyncIterator[bytes]:
        for i in range(0, len(payload), 50):
            yield payload[i : i + 50]

    async with _client(app) as client:
        resp = await client.post(
            "/upload",
            content=chunks(),
            headers={"content-type": f"multipart/form-data; boundary={boundary}"},
        )
    assert resp.status_code == 413
    assert resp.headers["content-type"] == PROBLEM


async def test_app_that_swallows_the_error_cannot_keep_reading() -> None:
    """Once over the limit, every further receive fails too; the client still gets 413."""
    attempts = 0

    async def stubborn(scope: Scope, receive: Receive, send: Send) -> None:
        nonlocal attempts
        for _ in range(3):
            try:
                await receive()
            except Exception:  # simulates an app that swallows errors
                attempts += 1
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async with _client(stubborn) as client:
        resp = await client.post("/", content=Chunks([LIMIT + 1, 10, 10]))
    assert attempts == 3
    assert resp.status_code == 413


async def test_limit_passed_after_the_response_started_propagates() -> None:
    """Nothing can be replaced once the app has started answering; the error surfaces."""

    async def answers_then_reads(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        while (await receive()).get("more_body", False):
            pass

    async with _client(answers_then_reads) as client:
        with pytest.raises(_BodyTooLargeError):
            await client.post("/", content=Chunks([60, 60]))


async def test_other_errors_propagate() -> None:
    async def broken(scope: Scope, receive: Receive, send: Send) -> None:
        raise RuntimeError("boom")

    async with _client(broken) as client:
        with pytest.raises(RuntimeError, match="boom"):
            await client.post("/", content=b"x")


async def test_non_http_scopes_pass_through() -> None:
    seen: list[str] = []

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        seen.append(scope["type"])

    async def noop_receive() -> Message:
        return {}

    async def noop_send(message: Message) -> None:
        return None

    await BodySizeLimitMiddleware(app, max_bytes=LIMIT)(
        {"type": "lifespan"}, noop_receive, noop_send
    )
    assert seen == ["lifespan"]
