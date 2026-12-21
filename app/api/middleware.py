"""ASGI middleware that rejects oversized request bodies before anything reads them.

FastAPI parses multipart forms (and spools uploads) before route dependencies run,
so a size check in the router only happens after the whole body was received. This
middleware looks at ``Content-Length`` first and answers 413 without reading the body.
The app passes ``MAX_UPLOAD_BYTES + MULTIPART_OVERHEAD_BYTES`` (64 KiB by default), so a
file right at the upload limit still fits once wrapped in multipart.

Bodies without a ``Content-Length`` (chunked transfer encoding) pass through here and
are still limited by the router's check on the uploaded file, which only runs after the
body was received; counting bytes as they arrive is planned for step 7.
"""

from starlette.types import ASGIApp, Receive, Scope, Send

from app.core.errors import PayloadTooLargeError, problem_response


class ContentLengthLimitMiddleware:
    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            length = _content_length(scope)
            if length is not None and length > self.max_bytes:
                response = problem_response(
                    PayloadTooLargeError(
                        f"request body is {length} bytes; the limit is {self.max_bytes} bytes"
                    )
                )
                # Close the connection: the client may still be sending the body.
                response.headers["Connection"] = "close"
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


def _content_length(scope: Scope) -> int | None:
    for name, value in scope.get("headers", ()):
        if name == b"content-length":
            try:
                return int(value)
            except ValueError:
                return None  # malformed; the server or the form parser rejects it
    return None
