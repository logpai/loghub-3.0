from __future__ import annotations

from datetime import datetime
from typing import Any

import frappe

from oa_hub.api.v1.attachments import REQUEST_TYPES, _require_service_actor
from oa_hub.domain.idempotency import execute_once


TYPE_TO_DOCTYPE = {request_type: doctype for doctype, request_type in REQUEST_TYPES.items()}
TITLE_FIELDS = {
    "OA Contract Request": "contract_title",
    "OA Expense Request": "reimbursement_title",
    "OA Leave Request": "leave_type",
}
SUMMARY_FIELDS = {
    "OA Contract Request": "summary",
    "OA Expense Request": "payment_receipt_information",
    "OA Leave Request": "reason",
}
ROLE_IDS = {
    "OA Manager": "oa_manager",
    "OA HR": "oa_hr",
    "OA Finance": "oa_finance",
    "OA Legal": "oa_legal",
}


def _iso(value: Any) -> str:
    if isinstance(value, datetime):
        return value.isoformat(timespec="seconds") + ("Z" if value.tzinfo is None else "")
    return str(value)


def _request_document(doctype: str, name: str) -> dict[str, Any]:
    if doctype not in REQUEST_TYPES or not frappe.db.exists(doctype, name):
        frappe.throw("OA_NOT_FOUND: request does not exist", frappe.DoesNotExistError)
    request = frappe.get_doc(doctype, name)
    tasks: list[dict[str, Any]] = []
    actions: list[dict[str, Any]] = []
    if request.approval_instance:
        tasks = frappe.get_all(
            "OA Approval Task",
            filters={"instance": request.approval_instance},
            fields=["approver_sub", "candidate_role", "candidate_group"],
            ignore_permissions=True,
        )
        actions = frappe.get_all(
            "OA Approval Action",
            filters={"instance": request.approval_instance},
            fields=["actor_sub", "delegate_sub"],
            ignore_permissions=True,
        )
    participants = {
        str(value)
        for row in [*tasks, *actions]
        for value in (
            row.get("approver_sub"),
            row.get("actor_sub"),
            row.get("delegate_sub"),
        )
        if value
    }
    groups = {str(row.candidate_group) for row in tasks if row.candidate_group}
    role_ids = {
        ROLE_IDS[str(row.candidate_role)] for row in tasks if row.candidate_role in ROLE_IDS
    }
    attachment_rows = frappe.get_all(
        "OA Attachment",
        filters={
            "parent_doctype": doctype,
            "parent_name": name,
            "is_deleted": 0,
            "sync_status": ["!=", "DELETED"],
        },
        fields=["filename", "classification"],
        ignore_permissions=True,
    )
    classification = "INTERNAL"
    if doctype == "OA Contract Request":
        classification = str(request.confidentiality_level or "INTERNAL").upper()
    rank = {"INTERNAL": 0, "CONFIDENTIAL": 1, "RESTRICTED": 2}
    for attachment in attachment_rows:
        candidate = str(attachment.classification or "INTERNAL").upper()
        if rank.get(candidate, 0) > rank.get(classification, 0):
            classification = candidate
    return {
        "request_id": str(request.name),
        "request_type": REQUEST_TYPES[doctype],
        "title": str(request.get(TITLE_FIELDS[doctype]) or request.request_id),
        "status": str(request.business_status),
        "requester_sub": str(request.requester_sub),
        "department_id": str(request.department_id),
        "participant_subs": sorted(participants),
        "viewer_group_ids": sorted(groups),
        "viewer_role_ids": sorted(role_ids),
        "department_role_ids": sorted(ROLE_IDS.values()),
        "global_viewer_role_ids": ["oa_business_admin"],
        "classification": classification,
        "created_at": _iso(request.creation),
        "updated_at": _iso(request.modified),
        "summary": str(request.get(SUMMARY_FIELDS[doctype]) or ""),
        "attachment_names": sorted(str(row.filename) for row in attachment_rows),
        "aggregate_version": int(request.version),
        "is_deleted": bool(request.is_deleted),
    }


@frappe.whitelist(methods=["POST"])
def get_document(parent_doctype: str, parent_name: str) -> dict[str, Any]:
    _require_service_actor()
    return _request_document(parent_doctype, parent_name)


@frappe.whitelist(methods=["POST"])
def export_documents(
    request_type: str | None = None,
    from_date: str | None = None,
    cursor: str | None = None,
    page_size: int = 100,
) -> dict[str, Any]:
    """Export canonical documents from Frappe, independent of RabbitMQ history."""
    _require_service_actor()
    if request_type and request_type not in TYPE_TO_DOCTYPE:
        frappe.throw("OA_VALIDATION_FAILED: unsupported request type", frappe.ValidationError)
    limit = min(max(int(page_size), 1), 500)
    doctypes = [TYPE_TO_DOCTYPE[request_type]] if request_type else sorted(REQUEST_TYPES)
    rows: list[tuple[str, str, str]] = []
    for doctype in doctypes:
        filters: dict[str, Any] = {}
        if from_date:
            filters["modified"] = [">=", from_date]
        for row in frappe.get_all(
            doctype,
            filters=filters,
            fields=["name", "modified"],
            order_by="modified asc, name asc",
            ignore_permissions=True,
        ):
            key = f"{_iso(row.modified)}|{doctype}|{row.name}"
            if not cursor or key > cursor:
                rows.append((key, doctype, str(row.name)))
    rows.sort(key=lambda item: item[0])
    selected = rows[:limit]
    return {
        "items": [_request_document(doctype, name) for _, doctype, name in selected],
        "next_cursor": selected[-1][0] if len(rows) > limit else None,
    }


@frappe.whitelist(methods=["POST"])
def event_status(event_id: str) -> dict[str, Any]:
    _require_service_actor()
    import hashlib

    scope_key = hashlib.sha256(f"search.index\0system\0{event_id}".encode()).hexdigest()
    return {
        "event_id": event_id,
        "processed": bool(frappe.db.exists("OA Idempotency Record", scope_key)),
    }


@frappe.whitelist(methods=["POST"])
def complete_event(event_id: str, aggregate_version: int, result: str) -> dict[str, Any]:
    _require_service_actor()
    payload = {"aggregate_version": int(aggregate_version), "result": str(result)}
    stored = execute_once(
        scope="search.index",
        key=event_id,
        actor_sub="system",
        payload=payload,
        operation=lambda: {"event_id": event_id, **payload},
    )
    return {**stored.body, "idempotency_replayed": stored.replayed}
