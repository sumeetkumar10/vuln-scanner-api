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
        413: "Upload, manifest entries or dependencies over the limit, or too many findings (the "
        "scan is then saved as failed, see scan_id)",
        415: "Unknown manifest format",
        422: "Malformed or undecodable manifest, text that can't be stored, or invalid request",
        500: "Unexpected error",
        502: "OSV unavailable; the scan is saved as failed (see scan_id)",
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
    limit = settings.max_upload_bytes
    content = await file.read(limit + 1)
    if len(content) > limit:
        raise PayloadTooLargeError(f"upload is larger than {limit} bytes")
    report = await service.create_scan(
        content, filename=file.filename or "", format_name=format_name or None
    )
    response.headers["Location"] = str(request.url_for("get_scan", scan_id=str(report.id)))
    return report


@router.get(
    "/{scan_id}",
    response_model=ScanReport,
    responses={
        404: {"description": "Unknown scan id", "content": {"application/problem+json": {}}}
    },
)
async def get_scan(
    scan_id: uuid.UUID, service: Annotated[ScanService, Depends(get_scan_service)]
) -> ScanReport:
    return await service.get_scan(scan_id)
