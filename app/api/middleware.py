"""ASGI middleware that limits request body size before anything buffers the body.

FastAPI parses multipart forms (and spools uploads) before route dependencies run, so a
size check in the router only happens after the whole body was received. This middleware
enforces the limit itself, in two ways:

1. ``Content-Length`` over the limit → 413 at once, without reading the body.
2. Every request (chunked ones included, which have no ``Content-Length``): body bytes
   are counted as they arrive, and reading stops as soon as the count passes the limit.

For (2) the wrapped ``receive`` raises once the limit is passed. FastAPI turns any error
while reading the body into a 400 ("There was an error parsing the body"), so the
middleware also wraps ``send``: once the limit is passed it drops whatever the app tries
to send and answers 413 itself. If the app had already started its response, nothing can
be replaced; the error then propagates and the server closes the connection.

The app passes ``MAX_UPLOAD_BYTES + MULTIPART_OVERHEAD_BYTES`` (64 KiB by default), so a
file right at the upload limit still fits once wrapped in multipart. The router still
checks the file itself against ``MAX_UPLOAD_BYTES``.
"""

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.errors import PayloadTooLargeError, problem_response


class _BodyTooLargeError(Exception):
    """Raised from the wrapped ``receive``; never leaves this middleware."""


class BodySizeLimitMiddleware:
    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        length = _content_length(scope)
        if length is not None and length > self.max_bytes:
            await self._reject(
                scope,
                receive,
                send,
                f"request body is {length} bytes; the limit is {self.max_bytes} bytes",
            )
            return

        received = 0
        response_started = False
        rejecting = False  # limit passed before the app started its response

        async def limited_receive() -> Message:
            nonlocal received, rejecting
            if rejecting:
                raise _BodyTooLargeError
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    rejecting = not response_started
                    raise _BodyTooLargeError
            return message

        async def guarded_send(message: Message) -> None:
            nonlocal response_started
            if rejecting:
                return  # the app's error response for the aborted read; 413 replaces it
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, guarded_send)
        except Exception:
            # Whatever the aborted read turned into (our exception, FastAPI's 400 wrapper
            # or anything else) is replaced by the 413; other errors propagate.
            if not rejecting:
                raise
        if rejecting:
            await self._reject(
                scope,
                receive,
                send,
                f"request body is larger than the limit of {self.max_bytes} bytes",
            )

    async def _reject(self, scope: Scope, receive: Receive, send: Send, detail: str) -> None:
        response = problem_response(PayloadTooLargeError(detail))
        # Close the connection: the client may still be sending the body.
        response.headers["Connection"] = "close"
        await response(scope, receive, send)


def _content_length(scope: Scope) -> int | None:
    for name, value in scope.get("headers", ()):
        if name == b"content-length":
            try:
                return int(value)
            except ValueError:
                return None  # malformed; the server or the form parser rejects it
    return None
