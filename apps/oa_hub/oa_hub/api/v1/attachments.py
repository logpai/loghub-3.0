from __future__ import annotations

from datetime import datetime
from typing import Any

import frappe
from frappe.utils import now_datetime

from oa_hub.api.v1.common import idempotency_key, principal, trace_id
from oa_hub.domain.files import canonical_request_directory, join_canonical_file, normalize_filename
from oa_hub.domain.idempotency import execute_once
from oa_hub.events import add_outbox_event


REQUEST_TYPES = {
    "OA Contract Request": "contract",
    "OA Expense Request": "expense",
    "OA Leave Request": "leave",
}


def _require_service_actor() -> Any:
    actor = principal()
    if "OA Business Admin" not in frappe.get_roles(actor.user):
        frappe.throw(
            "OA_PERMISSION_DENIED: integration service role required", frappe.PermissionError
        )
    return actor


@frappe.whitelist(methods=["POST"])
def register(
    parent_doctype: str,
    parent_name: str,
    filename: str,
    mime_type: str,
    size_bytes: int,
    owner_sub: str,
    classification: str = "INTERNAL",
    idempotency_key_value: str | None = None,
) -> dict[str, Any]:
    actor = _require_service_actor()
    if parent_doctype not in REQUEST_TYPES:
        frappe.throw("OA_VALIDATION_FAILED: unsupported parent DocType", frappe.ValidationError)
    request = frappe.get_doc(parent_doctype, parent_name)
    if not frappe.db.exists("OA Employee Profile", {"keycloak_sub": owner_sub, "active": 1}):
        frappe.throw("OA_VALIDATION_FAILED: attachment owner is not active", frappe.ValidationError)
    tenant = frappe.conf.get("oa_tenant_id")
    if not tenant:
        frappe.throw("OA_VALIDATION_FAILED: oa_tenant_id is not configured", frappe.ValidationError)
    normalized = normalize_filename(filename)
    created_at = request.creation
    year = created_at.year if isinstance(created_at, datetime) else int(str(created_at)[:4])
    directory = canonical_request_directory(
        tenant=str(tenant),
        request_type=REQUEST_TYPES[parent_doctype],
        year=year,
        request_id=request.request_id,
    )
    path = join_canonical_file(directory, normalized)
    key = idempotency_key(idempotency_key_value)
    payload = {
        "parent_doctype": parent_doctype,
        "parent_name": parent_name,
        "filename": normalized,
        "mime_type": mime_type,
        "size_bytes": int(size_bytes),
        "owner_sub": owner_sub,
        "classification": classification,
    }

    def operation() -> dict[str, Any]:
        attachment = frappe.get_doc(
            {
                "doctype": "OA Attachment",
                **payload,
                "path": path,
                "sync_status": "PENDING",
            }
        ).insert(ignore_permissions=True)
        return {
            "attachment_id": attachment.attachment_id,
            "request_id": request.request_id,
            "filename": normalized,
            "path": path,
            "mime_type": mime_type,
            "size_bytes": int(size_bytes),
            "status": "PENDING",
        }

    response = execute_once(
        scope="attachments.register",
        key=key,
        actor_sub=actor.keycloak_sub,
        payload=payload,
        operation=operation,
    )
    return {**response.body, "idempotency_replayed": response.replayed}


@frappe.whitelist(methods=["POST"])
def update_sync(
    attachment_id: str,
    sync_status: str,
    nextcloud_file_id: str | None = None,
    etag: str | None = None,
    size_bytes: int | None = None,
    sync_error: str | None = None,
) -> dict[str, Any]:
    _require_service_actor()
    if sync_status not in {"SYNCED", "PENDING", "ERROR", "MISSING", "DELETED"}:
        frappe.throw("OA_VALIDATION_FAILED: invalid attachment sync status", frappe.ValidationError)
    frappe.db.get_value("OA Attachment", attachment_id, "name", for_update=True)
    attachment = frappe.get_doc("OA Attachment", attachment_id)
    previous_etag = attachment.etag
    attachment.nextcloud_file_id = nextcloud_file_id or attachment.nextcloud_file_id
    attachment.etag = etag or attachment.etag
    if size_bytes is not None:
        attachment.size_bytes = int(size_bytes)
    attachment.sync_status = sync_status
    attachment.sync_error = (sync_error or "")[:500]
    attachment.is_deleted = 1 if sync_status == "DELETED" else 0
    attachment.last_synced_at = now_datetime()
    attachment.save(ignore_permissions=True)

    event_id = None
    if etag and etag != previous_etag:
        request = frappe.get_doc(attachment.parent_doctype, attachment.parent_name)
        request.flags.oa_domain_transition = True
        request.version = int(request.version) + 1
        request.save(ignore_permissions=True)
        event_id = add_outbox_event(
            event_type=("oa.document.changed.v1" if previous_etag else "oa.document.uploaded.v1"),
            aggregate=request,
            trace_id=trace_id(),
            data={
                "attachment_id": attachment.attachment_id,
                "request_id": request.request_id,
                "filename": attachment.filename,
                "previous_etag": previous_etag or None,
                "etag": etag,
                "status": sync_status,
                "version": request.version,
            },
        )
    return {
        "attachment_id": attachment.attachment_id,
        "status": attachment.sync_status,
        "etag": attachment.etag,
        "event_id": event_id,
    }


@frappe.whitelist(methods=["POST"])
def get_metadata(attachment_id: str) -> dict[str, Any]:
    _require_service_actor()
    attachment = frappe.get_doc("OA Attachment", attachment_id)
    return {
        field: attachment.get(field)
        for field in (
            "attachment_id",
            "parent_doctype",
            "parent_name",
            "nextcloud_file_id",
            "path",
            "filename",
            "etag",
            "approved_etag",
            "mime_type",
            "size_bytes",
            "classification",
            "owner_sub",
            "last_synced_at",
            "sync_status",
            "is_deleted",
        )
    }


@frappe.whitelist(methods=["POST"])
def export_for_reconciliation(
    cursor: str | None = None, page_size: int = 100
) -> dict[str, Any]:
    """Export Frappe-authoritative active attachment and viewer metadata."""
    _require_service_actor()
    limit = min(max(int(page_size), 1), 500)
    filters: dict[str, Any] = {"is_deleted": 0, "sync_status": ["!=", "DELETED"]}
    if cursor:
        filters["name"] = [">", cursor]
    rows = frappe.get_all(
        "OA Attachment",
        filters=filters,
        fields=[
            "name",
            "attachment_id",
            "parent_doctype",
            "parent_name",
            "nextcloud_file_id",
            "path",
            "etag",
            "size_bytes",
            "owner_sub",
            "sync_status",
        ],
        order_by="name asc",
        limit_page_length=limit + 1,
        ignore_permissions=True,
    )
    selected = rows[:limit]
    items: list[dict[str, Any]] = []
    from oa_hub.api.v1.search import _request_document

    for row in selected:
        document = _request_document(str(row.parent_doctype), str(row.parent_name))
        viewers = {
            str(row.owner_sub),
            str(document["requester_sub"]),
            *(str(value) for value in document["participant_subs"]),
        }
        items.append(
            {
                field: row.get(field)
                for field in (
                    "attachment_id",
                    "parent_doctype",
                    "parent_name",
                    "nextcloud_file_id",
                    "path",
                    "etag",
                    "size_bytes",
                    "owner_sub",
                    "sync_status",
                )
            }
            | {"viewer_subs": sorted(value for value in viewers if value)}
        )
    return {
        "items": items,
        "next_cursor": str(selected[-1].name) if len(rows) > limit else None,
    }
