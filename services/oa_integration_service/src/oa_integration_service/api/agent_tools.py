from __future__ import annotations

import hmac
from pathlib import PurePosixPath
from typing import Annotated, Any, AsyncIterator, cast

from fastapi import APIRouter, Header, HTTPException, Request


router = APIRouter(prefix="/internal/v1/tools")
ALLOWED = {
    "get-request",
    "list-my-requests",
    "retrieve-authorized-document",
    "search-policy",
    "get-workflow-status",
    "create-draft",
    "attach-generated-report",
}
DOCTYPE_BY_TYPE = {
    "contract": "OA Contract Request",
    "expense": "OA Expense Request",
    "leave": "OA Leave Request",
}


async def one_chunk(content: bytes) -> AsyncIterator[bytes]:
    yield content


@router.post("/{tool_name}")
async def invoke(
    tool_name: str,
    body: dict[str, Any],
    request: Request,
    service_secret: Annotated[str | None, Header(alias="X-OA-Service-Secret")] = None,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> dict[str, Any]:
    expected = request.app.state.settings.SERVICE_DELEGATION_SECRET.get_secret_value()
    if not expected or not service_secret or not hmac.compare_digest(service_secret, expected):
        raise HTTPException(401, "OA_SERVICE_AUTH_REQUIRED")
    if tool_name not in ALLOWED or not body.get("_actor_sub") or not idempotency_key:
        raise HTTPException(422, "OA_TOOL_VALIDATION_FAILED")
    actor_sub = str(body.pop("_actor_sub"))
    body.pop("_tenant", None)
    if tool_name == "attach-generated-report":
        request_type = str(body.get("request_type", ""))
        request_id = str(body.get("request_id", ""))
        report = str(body.get("content", ""))
        filename = str(body.get("filename", "generated-report.txt"))
        if (
            request_type not in DOCTYPE_BY_TYPE
            or not request_id
            or not report
            or len(report.encode()) > 1_000_000
        ):
            raise HTTPException(422, "OA_TOOL_VALIDATION_FAILED")
        from oa_integration_service.domain.files import normalize_filename

        filename = normalize_filename(filename)
        if not filename.endswith(".txt"):
            raise HTTPException(422, "OA_TOOL_VALIDATION_FAILED")
        acl = await request.app.state.frappe.resolve_acl(
            DOCTYPE_BY_TYPE[request_type], request_id, actor_sub
        )
        if not acl.get("can_write"):
            raise HTTPException(404, "OA_NOT_FOUND")
        content = report.encode("utf-8")
        reserved = await request.app.state.frappe.reserve_attachment(
            {
                "parent_doctype": DOCTYPE_BY_TYPE[request_type],
                "parent_name": request_id,
                "filename": filename,
                "mime_type": "text/plain",
                "size_bytes": len(content),
                "owner_sub": actor_sub,
                "classification": "INTERNAL",
            },
            idempotency_key,
        )
        path = str(reserved["path"])
        directory = str(PurePosixPath(path).parent)
        await request.app.state.nextcloud.ensure_directory(directory)
        remote = await request.app.state.nextcloud.upload(path, one_chunk(content))
        await request.app.state.nextcloud.share_directory(directory, actor_sub)
        synced = await request.app.state.frappe.update_attachment(
            {
                "attachment_id": reserved["attachment_id"],
                "sync_status": "SYNCED",
                "nextcloud_file_id": remote.file_id,
                "etag": remote.etag,
                "size_bytes": remote.size_bytes,
            }
        )
        return {
            "attachment_id": reserved["attachment_id"],
            "status": synced["status"],
            "etag": synced["etag"],
        }
    return cast(
        dict[str, Any],
        await request.app.state.frappe.agent_tool(
            tool_name.replace("-", "_"), actor_sub, body, idempotency_key
        ),
    )
