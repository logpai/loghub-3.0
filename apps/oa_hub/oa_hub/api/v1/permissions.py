from __future__ import annotations

from typing import Any

import frappe

from oa_hub.api.v1.attachments import REQUEST_TYPES, _require_service_actor


@frappe.whitelist(methods=["POST"])
def resolve(parent_doctype: str, parent_name: str, actor_sub: str) -> dict[str, Any]:
    """Resolve an end-user ACL for a trusted internal service."""
    _require_service_actor()
    if parent_doctype not in REQUEST_TYPES:
        frappe.throw("OA_VALIDATION_FAILED: unsupported parent DocType", frappe.ValidationError)
    request = frappe.get_doc(parent_doctype, parent_name)
    profile_name = frappe.db.get_value(
        "OA Employee Profile", {"keycloak_sub": actor_sub, "active": 1}, "name"
    )
    if not profile_name:
        return {"exists": True, "can_read": False, "can_write": False, "reason": "inactive"}
    profile = frappe.get_doc("OA Employee Profile", profile_name)
    roles = set(frappe.get_roles(profile.user))
    participant = bool(
        request.approval_instance
        and frappe.db.exists(
            "OA Approval Task",
            {
                "instance": request.approval_instance,
                "approver_sub": actor_sub,
            },
        )
    )
    role_candidate = bool(
        request.approval_instance
        and frappe.db.exists(
            "OA Approval Task",
            {
                "instance": request.approval_instance,
                "candidate_role": ["in", sorted(roles)],
            },
        )
    )
    owner = request.requester_sub == actor_sub
    department_approver = bool(
        request.department_id == profile.department_id
        and roles & {"OA Manager", "OA HR", "OA Finance", "OA Legal"}
    )
    business_admin = "OA Business Admin" in roles
    can_read = owner or participant or role_candidate or department_approver or business_admin
    can_write = bool(
        can_read
        and owner
        and request.business_status in {"DRAFT", "CHANGES_REQUESTED", "IN_REVIEW"}
    )
    return {
        "exists": True,
        "can_read": can_read,
        "can_write": can_write,
        "request_id": request.request_id,
        "request_type": REQUEST_TYPES[parent_doctype],
        "status": request.business_status,
        "version": request.version,
        "requester_sub": request.requester_sub,
        "department_id": request.department_id,
        "participant": participant or role_candidate,
    }
