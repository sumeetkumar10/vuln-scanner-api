"""Domain exceptions and their mapping to RFC 7807 problem+json responses.

This module is the only place that turns errors into HTTP responses: domain
exceptions (``AppError``), request validation errors and Starlette HTTP errors
(unknown route, wrong method) all become ``application/problem+json``. Anything else
becomes a generic 500, and the details only go to the log.
"""

import errno
import logging
from http import HTTPStatus

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.redact import redact_urls
from app.core.text import shorten

logger = logging.getLogger(__name__)

PROBLEM_JSON = "application/problem+json"
# A backstop: messages shorten the input they echo, so that they stay complete.
_MAX_DETAIL = 1_000
# Seconds. Uploads hold temporary storage only while they are being received.
_STORAGE_RETRY_AFTER = 5
_NO_SPACE = frozenset({errno.ENOSPC, errno.EDQUOT})


class AppError(Exception):
    status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR
    title: str = "Internal error"

    def __init__(self, detail: str, *, extra: dict[str, str] | None = None) -> None:
        detail = redact_urls(detail)  # it can quote an upload; saved with a failed scan too
        super().__init__(detail)
        self.detail = detail
        # RFC 7807 extension members, e.g. {"scan_id": "..."} for a failed scan.
        self.extra = {key: redact_urls(value) for key, value in (extra or {}).items()}


class NotFoundError(AppError):
    status_code = status.HTTP_404_NOT_FOUND
    title = "Not found"


class PayloadTooLargeError(AppError):
    status_code = status.HTTP_413_CONTENT_TOO_LARGE
    title = "Payload too large"


class TooManyFindingsError(AppError):
    """The scan would have too many findings. It fails, because findings are never left out."""

    status_code = status.HTTP_413_CONTENT_TOO_LARGE
    title = "Too many findings"


class UnsupportedFormatError(AppError):
    status_code = status.HTTP_415_UNSUPPORTED_MEDIA_TYPE
    title = "Unsupported manifest format"


class ManifestParseError(AppError):
    status_code = status.HTTP_422_UNPROCESSABLE_CONTENT
    title = "Invalid manifest"


class InvalidUploadError(AppError):
    status_code = status.HTTP_422_UNPROCESSABLE_CONTENT
    title = "Invalid upload"


class UpstreamUnavailableError(AppError):
    status_code = status.HTTP_502_BAD_GATEWAY
    title = "Vulnerability database unavailable"


class UnreadableResponseError(UpstreamUnavailableError):
    """OSV answered, but with something we can't read or store.

    For the details of a single advisory it is caught, and the finding is kept as UNKNOWN.
    """


class StorageFullError(AppError):
    """There is no room to receive an upload right now."""

    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    title = "Temporary storage full"


class ScanFailedError(AppError):
    """An unexpected error after the scan was saved as pending; the scan is now failed."""

    title = "Scan failed"


def problem(status_code: int, title: str, detail: str, **extra: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "type": "about:blank",
            "title": _safe(title),
            "status": status_code,
            "detail": _safe(detail),
            **{key: _safe(value) for key, value in extra.items()},
        },
        media_type=PROBLEM_JSON,
    )


def _safe(text: str) -> str:
    """Cut long text, and escape lone surrogates, which can't be encoded in a response."""
    return shorten(text, _MAX_DETAIL).encode("utf-8", "backslashreplace").decode("utf-8")


def problem_response(exc: AppError) -> JSONResponse:
    """Render a domain exception; also used by middleware that runs outside the handlers."""
    return problem(exc.status_code, exc.title, exc.detail, **exc.extra)


async def _app_error_handler(_: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, AppError):  # the handler is registered for this type only
        raise TypeError(f"unexpected exception type {type(exc).__name__}") from exc
    return problem_response(exc)


async def _validation_error_handler(_: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, RequestValidationError):  # the handler is registered for this type only
        raise TypeError(f"unexpected exception type {type(exc).__name__}") from exc
    # Field locations and pydantic's messages only; the raw `input` values are left out
    # (a message may still quote a fragment, e.g. the offending character of a UUID).
    parts = [
        f"{'.'.join(str(p) for p in error.get('loc', ()))}: {error.get('msg', 'invalid')}"
        for error in exc.errors()
    ]
    return problem(
        status.HTTP_422_UNPROCESSABLE_CONTENT,
        "Invalid request",
        "; ".join(parts) or "invalid request",
    )


async def _http_error_handler(_: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, StarletteHTTPException):  # the handler is registered for this type only
        raise TypeError(f"unexpected exception type {type(exc).__name__}") from exc
    # FastAPI turns every error while it receives a form into a 400, with the error as the cause.
    if exc.status_code == status.HTTP_400_BAD_REQUEST and _is_no_space(exc.__cause__):
        return _storage_full_response()
    response = problem(exc.status_code, _reason(exc.status_code), str(exc.detail))
    if exc.headers:
        response.headers.update(exc.headers)
    return response


def _is_no_space(exc: BaseException | None) -> bool:
    return isinstance(exc, OSError) and exc.errno in _NO_SPACE


def _storage_full_response() -> JSONResponse:
    logger.warning("upload refused: temporary storage is full")
    response = problem_response(
        StorageFullError("no temporary storage left to receive the upload; try again later")
    )
    response.headers["Retry-After"] = str(_STORAGE_RETRY_AFTER)
    # Not "Connection: close": a client that is still sending would get a reset instead of this.
    return response


async def _unexpected_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """Starlette re-raises the error after sending this, so the server may log it too."""
    logger.error("unhandled error: %s %s", request.method, request.url.path, exc_info=exc)
    return problem(
        status.HTTP_500_INTERNAL_SERVER_ERROR, "Internal error", "unexpected internal error"
    )


def _reason(status_code: int) -> str:
    try:
        return HTTPStatus(status_code).phrase
    except ValueError:
        return "Error"


def register_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(AppError, _app_error_handler)
    app.add_exception_handler(RequestValidationError, _validation_error_handler)
    app.add_exception_handler(StarletteHTTPException, _http_error_handler)
    app.add_exception_handler(Exception, _unexpected_error_handler)
