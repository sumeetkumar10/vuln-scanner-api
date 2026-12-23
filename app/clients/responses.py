"""Read responses from an outside API without trusting their size or content.

* ``send_limited`` reads at most ``max_bytes`` of a body, counted after decompression and while it
  arrives, so neither a huge response nor a compressed bomb is ever in memory as a whole.
* ``parse_storable_json`` accepts only JSON that can be stored in PostgreSQL.

Both raise ``UnreadableResponseError``. Messages never quote the response.
"""

import json
import math
import zlib
from typing import Any, Never

import httpx

from app.core.errors import UnreadableResponseError
from app.core.text import UNSTORABLE, is_storable
from app.core.types import JsonObject

# httpx also accepts brotli and zstd if a library for them is installed, but only a gzip body is
# unpacked here with a limit.
_ACCEPT_ENCODING = {"Accept-Encoding": "gzip"}
_GZIP_WBITS = 16 + zlib.MAX_WBITS
# They describe the body as it was sent, not the one that is returned.
_BODY_HEADERS = ("Content-Encoding", "Content-Length", "Transfer-Encoding")
# Real advisories have about 8 levels. PostgreSQL and Python refuse a few thousand.
_MAX_DEPTH = 100


async def send_limited(
    http: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    what: str,
    max_bytes: int,
    headers: dict[str, str],
    json: JsonObject | None = None,
) -> httpx.Response:
    """Send a request and return its response, read and already closed.

    The body of an error status isn't read; the returned response has an empty one.
    """
    async with http.stream(
        method, url, json=json, headers={**headers, **_ACCEPT_ENCODING}
    ) as response:
        body = await _read(response, what, max_bytes) if response.is_success else b""
    kept = httpx.Headers(response.headers)
    for name in _BODY_HEADERS:
        kept.pop(name, None)
    return httpx.Response(response.status_code, headers=kept, content=body)


async def _read(response: httpx.Response, what: str, max_bytes: int) -> bytes:
    encoding = response.headers.get("Content-Encoding", "identity").strip().lower()
    if encoding not in ("identity", "gzip"):
        raise UnreadableResponseError(f"{what}: unexpected compression")
    unzip = zlib.decompressobj(_GZIP_WBITS) if encoding == "gzip" else None
    body = bytearray()
    received = 0
    async for chunk in response.aiter_raw():
        # Counted too, because compressed data can also unpack to nothing.
        received += len(chunk)
        if unzip is None:
            body += chunk
        else:
            try:
                # Stops one byte over the limit, however much the chunk would unpack to.
                body += unzip.decompress(chunk, max_bytes - len(body) + 1)
            except zlib.error:
                raise UnreadableResponseError(f"{what}: invalid gzip data") from None
        if max(received, len(body)) > max_bytes:
            raise UnreadableResponseError(
                f"{what}: response is over the limit of {max_bytes} bytes"
            )
    if unzip is not None and (not unzip.eof or unzip.unused_data):
        raise UnreadableResponseError(f"{what}: invalid gzip data")
    return bytes(body)


def parse_storable_json(content: bytes, what: str) -> object:
    """Parse JSON that PostgreSQL can store.

    Refused: invalid JSON or UTF-8, NaN and infinity (also as a number too large for a float),
    integers too long for Python, nesting that is too deep, NUL characters and lone surrogates.
    """
    try:
        value: object = json.loads(
            content.decode("utf-8"), parse_constant=_refuse_constant, parse_float=_finite
        )
    except (ValueError, RecursionError):  # ValueError includes JSON and Unicode errors
        raise UnreadableResponseError(f"{what}: response is not valid JSON") from None
    _check_storable(value, what)
    return value


def _refuse_constant(name: str) -> Never:
    raise ValueError(f"{name} is not JSON")


def _finite(text: str) -> float:
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("number too large")
    return number


def _check_storable(root: object, what: str) -> None:
    # Any: JSON values of every type. Not recursive, so that the depth can't be a problem here.
    level: list[Any] = [root]
    for _ in range(_MAX_DEPTH):
        deeper: list[Any] = []
        for value in level:
            if isinstance(value, str):
                if not is_storable(value):
                    raise UnreadableResponseError(f"{what}: response {UNSTORABLE}")
            elif isinstance(value, dict):
                deeper.extend(value)
                deeper.extend(value.values())
            elif isinstance(value, list):
                deeper.extend(value)
        if not deeper:
            return
        level = deeper
    raise UnreadableResponseError(f"{what}: response is nested too deeply")
