from __future__ import annotations

import json
from typing import Any

import frappe

from oa_hub.api.v1.attachments import _require_service_actor
from oa_hub.domain.idempotency import execute_once


def _recipients(payload: dict[str, Any]) -> list[str]:
    event_type = payload.get("type")
    data = payload.get("data") or {}
    if event_type == "oa.approval.task.created.v1":
        if data.get("approver_sub"):
            user = frappe.db.get_value(
                "OA Employee Profile", {"keycloak_sub": data["approver_sub"], "active": 1}, "user"
            )
            return [user] if user else []
        if data.get("candidate_role"):
            users = frappe.get_all(
                "Has Role",
                filters={"role": data["candidate_role"], "parenttype": "User"},
                pluck="parent",
                ignore_permissions=True,
            )
            return [
                user
                for user in users
                if frappe.db.exists("OA Employee Profile", {"user": user, "active": 1})
            ]
    subject = str(payload.get("subject", ""))
    if "/" in subject:
        doctype, name = subject.split("/", 1)
        if frappe.db.exists(doctype, name):
            requester_sub = frappe.db.get_value(doctype, name, "requester_sub")
            user = frappe.db.get_value(
                "OA Employee Profile", {"keycloak_sub": requester_sub, "active": 1}, "user"
            )
            return [user] if user else []
    return []


def _write(payload: dict[str, Any], *, prefix: str = "") -> int:
    event_type = str(payload.get("type", ""))
    recipients = sorted(set(_recipients(payload)))
    title_by_type = {
        "oa.approval.task.created.v1": "New approval task",
        "oa.approval.action.completed.v1": "Approval request updated",
        "oa.request.submitted.v1": "Request submitted",
        "oa.document.changed.v1": "Document version updated",
        "oa.document.uploaded.v1": "Document uploaded",
        "oa.request.created.v1": "Request created",
        "oa.request.approved.v1": "Request approved",
        "oa.request.rejected.v1": "Request rejected",
    }
    title = prefix + title_by_type.get(event_type, "OA request updated")
    for user in recipients:
        frappe.get_doc(
            {
                "doctype": "Notification Log",
                "subject": title,
                "email_content": f"{title}: {payload.get('subject', '')}",
                "for_user": user,
                "type": "Alert",
                "from_user": "Administrator",
                "document_type": str(payload.get("subject", "/")).split("/", 1)[0],
                "document_name": str(payload.get("subject", "/")).split("/", 1)[-1],
            }
        ).insert(ignore_permissions=True)
    return len(recipients)


@frappe.whitelist(methods=["POST"])
def deliver(event_id: str, payload_json: str) -> dict[str, Any]:
    _require_service_actor()
    payload = json.loads(payload_json)

    def operation() -> dict[str, Any]:
        return {"event_id": event_id, "delivered": _write(payload)}

    result = execute_once(
        scope="notifications.deliver",
        key=event_id,
        actor_sub="system",
        payload=payload,
        operation=operation,
    )
    return {**result.body, "idempotency_replayed": result.replayed}


@frappe.whitelist(methods=["POST"])
def resend(event_id: str, idempotency_key_value: str) -> dict[str, Any]:
    actor = _require_service_actor()
    payload_json = frappe.db.get_value("OA Outbox Event", event_id, "payload_json")
    if not payload_json:
        frappe.throw("OA_NOT_FOUND: event does not exist", frappe.DoesNotExistError)
    payload = json.loads(payload_json)

    def operation() -> dict[str, Any]:
        return {"event_id": event_id, "delivered": _write(payload, prefix="Resent: ")}

    result = execute_once(
        scope="notifications.resend",
        key=idempotency_key_value,
        actor_sub=actor.keycloak_sub,
        payload={"event_id": event_id},
        operation=operation,
    )
    return {**result.body, "idempotency_replayed": result.replayed}
