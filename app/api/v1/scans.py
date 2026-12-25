"""POST /api/v1/scans and GET /api/v1/scans/{scan_id}. Thin: no logic, no DB access."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, Request, Response, UploadFile, status

from app.api.deps import get_app_settings, get_scan_service
from app.core.config import Settings
from app.core.errors import PayloadTooLargeError
from app.schemas.scan import ScanReport
from app.services.scan_service import ScanService

router = APIRouter(prefix="/scans", tags=["scans"])

_PROBLEMS = {
    code: {"description": text, "content": {"application/problem+json": {}}}
    for code, text in {
        400: "The body can't be read as a multipart form",
        413: "Upload, manifest entries or dependencies over the limit, or too many findings (the "
        "scan is then saved as failed, see scan_id)",
        415: "Unknown manifest format",
        422: "Malformed or undecodable manifest, text that can't be stored, or invalid request",
        500: "Unexpected error",
        502: "OSV unavailable; the scan is saved as failed (see scan_id)",
        503: "Temporary storage for uploads is full; retry after Retry-After seconds",
    }.items()
}


@router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    response_model=ScanReport,
    responses=_PROBLEMS,  # type: ignore[arg-type]  # FastAPI types responses with int|str keys
)
async def create_scan(
    request: Request,
    response: Response,
    file: Annotated[
        UploadFile, File(description="requirements.txt, package.json or package-lock.json")
    ],
    service: Annotated[ScanService, Depends(get_scan_service)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    format_name: Annotated[str | None, Form(alias="format")] = None,
) -> ScanReport:
    report = await service.create_scan(
        # Not in a variable, which would keep the upload in memory until the scan is done.
        await _read_and_release(request, file, settings.max_upload_bytes),
        filename=file.filename or "",
        format_name=format_name or None,
    )
    # Relative, because an absolute URL would be built from the Host header.
    root_path = request.scope.get("root_path", "").rstrip("/")
    path = request.app.url_path_for("get_scan", scan_id=str(report.id))
    response.headers["Location"] = f"{root_path}{path}"
    return report


async def _read_and_release(request: Request, file: UploadFile, limit: int) -> bytes:
    """Read the file, then close every file of the form, whatever its field name.

    FastAPI closes them only after the response. Until then each one over 1 MiB takes up temporary
    storage, and a scan can wait on OSV for a minute.
    """
    try:
        content = await file.read(limit + 1)
    finally:
        await request.close()
    if len(content) > limit:
        raise PayloadTooLargeError(f"upload is larger than {limit} bytes")
    return content


@router.get(
    "/{scan_id}",
    response_model=ScanReport,
    responses={
        404: {"description": "Unknown scan id", "content": {"application/problem+json": {}}},
        422: {
            "description": "The scan id is not a UUID",
            "content": {"application/problem+json": {}},
        },
    },
)
async def get_scan(
    scan_id: uuid.UUID, service: Annotated[ScanService, Depends(get_scan_service)]
) -> ScanReport:
    return await service.get_scan(scan_id)
