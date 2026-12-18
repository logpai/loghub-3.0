from __future__ import annotations

from pathlib import PurePosixPath
from typing import Annotated, AsyncIterator, cast

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from prometheus_client import Counter, Histogram

from oa_integration_service.api.dependencies import current_principal, idempotency_header
from oa_integration_service.domain.files import (
    FilePolicyError,
    Principal,
    normalize_filename,
    validate_signature,
)
from oa_integration_service.nextcloud.client import (
    NextcloudDependencyError,
    NextcloudMissingError,
)
from oa_integration_service.frappe.client import FrappeClient
from oa_integration_service.nextcloud.client import NextcloudClient


router = APIRouter(prefix="/v1")
UPLOADS = Counter("oa_attachment_uploads_total", "Attachment upload outcomes", ["result"])
UPLOAD_BYTES = Histogram("oa_attachment_upload_bytes", "Successful attachment upload sizes")
ATTACHMENT_RECONCILIATIONS = Counter(
    "oa_attachment_reconciliations_total", "Attachment reconciliation outcomes", ["result"]
)
DOCTYPE_BY_TYPE = {
    "contract": "OA Contract Request",
    "expense": "OA Expense Request",
    "leave": "OA Leave Request",
}


async def _chunks(upload: UploadFile, maximum: int) -> AsyncIterator[bytes]:
    total = 0
    while chunk := await upload.read(1024 * 1024):
        total += len(chunk)
        if total > maximum:
            raise FilePolicyError("OA_VALIDATION_FAILED: upload exceeds configured maximum")
        yield chunk


@router.post(
    "/requests/{request_type}/{request_id}/attachments",
    status_code=status.HTTP_201_CREATED,
)
async def upload_attachment(
    request_type: str,
    request_id: str,
    request: Request,
    principal: Annotated[Principal, Depends(current_principal)],
    key: Annotated[str, Depends(idempotency_header)],
    file: Annotated[UploadFile, File()],
    classification: Annotated[str, Form()] = "INTERNAL",
) -> dict[str, object]:
    if request_type not in DOCTYPE_BY_TYPE:
        raise HTTPException(status_code=404, detail="OA_NOT_FOUND")
    settings = request.app.state.settings
    if file.size is not None and file.size > settings.UPLOAD_MAX_BYTES:
        raise HTTPException(status_code=413, detail="OA_VALIDATION_FAILED")
    filename = normalize_filename(file.filename or "")
    prefix = await file.read(8192)
    await file.seek(0)
    mime_type = validate_signature(filename, prefix, file.content_type or "")
    acl = await request.app.state.frappe.resolve_acl(
        DOCTYPE_BY_TYPE[request_type], request_id, principal.sub
    )
    if not acl.get("can_write"):
        raise HTTPException(status_code=404, detail="OA_NOT_FOUND")
    reserved = await request.app.state.frappe.reserve_attachment(
        {
            "parent_doctype": DOCTYPE_BY_TYPE[request_type],
            "parent_name": request_id,
            "filename": filename,
            "mime_type": mime_type,
            "size_bytes": file.size or 0,
            "owner_sub": principal.sub,
            "classification": classification,
        },
        key,
    )
    path = str(reserved["path"])
    directory = str(PurePosixPath(path).parent)
    try:
        await request.app.state.nextcloud.ensure_directory(directory)
        remote = await request.app.state.nextcloud.upload(
            path, _chunks(file, settings.UPLOAD_MAX_BYTES)
        )
        await request.app.state.nextcloud.share_directory(directory, principal.sub)
        synced = await request.app.state.frappe.update_attachment(
            {
                "attachment_id": reserved["attachment_id"],
                "sync_status": "SYNCED",
                "nextcloud_file_id": remote.file_id,
                "etag": remote.etag,
                "size_bytes": remote.size_bytes,
            }
        )
    except (NextcloudDependencyError, FilePolicyError) as exc:
        UPLOADS.labels(result="dependency_error").inc()
        await request.app.state.frappe.update_attachment(
            {
                "attachment_id": reserved["attachment_id"],
                "sync_status": "ERROR",
                "sync_error": str(exc),
            }
        )
        raise HTTPException(status_code=503, detail="OA_DEPENDENCY_UNAVAILABLE") from exc
    UPLOADS.labels(result="synced").inc()
    UPLOAD_BYTES.observe(remote.size_bytes)
    base = str(settings.FILES_PUBLIC_URL).rstrip("/")
    return {
        "attachment_id": reserved["attachment_id"],
        "request_id": request_id,
        "filename": filename,
        "mime_type": mime_type,
        "size_bytes": remote.size_bytes,
        "etag": synced["etag"],
        "status": synced["status"],
        "open_url": f"{base}/f/{remote.file_id}",
    }


async def _authorized_metadata(
    attachment_id: str, request: Request, principal: Principal, *, write: bool = False
) -> dict[str, object]:
    frappe_client = cast(FrappeClient, request.app.state.frappe)
    metadata = await frappe_client.attachment_metadata(attachment_id)
    acl = await frappe_client.resolve_acl(
        str(metadata["parent_doctype"]), str(metadata["parent_name"]), principal.sub
    )
    if not acl.get("can_write" if write else "can_read"):
        raise HTTPException(status_code=404, detail="OA_NOT_FOUND")
    return dict(metadata)


@router.get("/attachments/{attachment_id}")
async def get_attachment(
    attachment_id: str,
    request: Request,
    principal: Annotated[Principal, Depends(current_principal)],
) -> dict[str, object]:
    metadata = await _authorized_metadata(attachment_id, request, principal)
    base = str(request.app.state.settings.FILES_PUBLIC_URL).rstrip("/")
    return {
        key: value
        for key, value in metadata.items()
        if key not in {"path", "owner_sub", "parent_doctype", "parent_name"}
    } | {"open_url": f"{base}/f/{metadata['nextcloud_file_id']}"}


@router.post("/attachments/{attachment_id}/reconcile")
async def reconcile_attachment(
    attachment_id: str,
    request: Request,
    principal: Annotated[Principal, Depends(current_principal)],
) -> dict[str, object]:
    if "oa_business_admin" not in principal.roles:
        raise HTTPException(status_code=403, detail="OA_PERMISSION_DENIED")
    frappe_client = cast(FrappeClient, request.app.state.frappe)
    nextcloud_client = cast(NextcloudClient, request.app.state.nextcloud)
    metadata = await frappe_client.attachment_metadata(attachment_id)
    try:
        remote = await nextcloud_client.stat(str(metadata["path"]))
        ATTACHMENT_RECONCILIATIONS.labels(result="synced").inc()
        return await frappe_client.update_attachment(
            {
                "attachment_id": attachment_id,
                "sync_status": "SYNCED",
                "nextcloud_file_id": remote.file_id,
                "etag": remote.etag,
                "size_bytes": remote.size_bytes,
            }
        )
    except NextcloudMissingError:
        ATTACHMENT_RECONCILIATIONS.labels(result="missing").inc()
        return await frappe_client.update_attachment(
            {"attachment_id": attachment_id, "sync_status": "MISSING", "sync_error": "MISSING"}
        )


@router.delete("/attachments/{attachment_id}")
async def delete_attachment(
    attachment_id: str,
    request: Request,
    principal: Annotated[Principal, Depends(current_principal)],
) -> dict[str, object]:
    metadata = await _authorized_metadata(attachment_id, request, principal, write=True)
    nextcloud_client = cast(NextcloudClient, request.app.state.nextcloud)
    frappe_client = cast(FrappeClient, request.app.state.frappe)
    await nextcloud_client.delete(str(metadata["path"]))
    return await frappe_client.update_attachment(
        {"attachment_id": attachment_id, "sync_status": "DELETED"}
    )
