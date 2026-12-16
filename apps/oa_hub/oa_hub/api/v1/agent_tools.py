from __future__ import annotations

from typing import Any
import uuid

import frappe

from oa_hub.api.v1.attachments import _require_service_actor
from oa_hub.api.v1.permissions import resolve
from oa_hub.api.v1.search import _request_document
from oa_hub.domain.idempotency import execute_once
from oa_hub.events import add_outbox_event


REQUEST_DOCTYPES = {
    "contract": "OA Contract Request",
    "expense": "OA Expense Request",
    "leave": "OA Leave Request",
}
PROTECTED_FIELDS = {
    "doctype", "name", "request_id", "requester_sub", "department_id", "business_status",
    "approval_instance", "version", "run_id", "is_deleted", "owner", "creation", "modified",
}


def _profile(actor_sub: str) -> Any:
    name = frappe.db.get_value(
        "OA Employee Profile", {"keycloak_sub": actor_sub, "active": 1}, "name"
    )
    if not name:
        frappe.throw("OA_AUTH_REQUIRED: active delegated actor is required", frappe.AuthenticationError)
    return frappe.get_doc("OA Employee Profile", name)


def _request(arguments: dict[str, Any], actor_sub: str) -> tuple[str, str]:
    request_type = str(arguments.get("request_type", ""))
    name = str(arguments.get("request_id", ""))
    doctype = REQUEST_DOCTYPES.get(request_type, "")
    if not doctype or not name:
        frappe.throw("OA_VALIDATION_FAILED: request_type and request_id are required", frappe.ValidationError)
    acl = resolve(doctype, name, actor_sub)
    if not acl.get("can_read"):
        frappe.throw("OA_NOT_FOUND: request is not available", frappe.DoesNotExistError)
    return doctype, name


@frappe.whitelist(methods=["POST"])
def invoke(
    tool_name: str,
    actor_sub: str,
    arguments: dict[str, Any] | str,
    idempotency_key_value: str,
) -> dict[str, Any]:
    _require_service_actor()
    if isinstance(arguments, str):
        arguments = frappe.parse_json(arguments)
    if not isinstance(arguments, dict):
        frappe.throw("OA_VALIDATION_FAILED: tool arguments must be an object", frappe.ValidationError)
    profile = _profile(actor_sub)
    if tool_name in {"get_request", "get_workflow_status"}:
        doctype, name = _request(arguments, actor_sub)
        document = _request_document(doctype, name)
        return document if tool_name == "get_request" else {
            "request_id": document["request_id"],
            "request_type": document["request_type"],
            "status": document["status"],
            "aggregate_version": document["aggregate_version"],
        }
    if tool_name == "list_my_requests":
        items = []
        for request_type, doctype in REQUEST_DOCTYPES.items():
            for row in frappe.get_all(
                doctype,
                filters={"requester_sub": actor_sub, "is_deleted": 0},
                fields=["name", "request_id", "business_status", "version", "modified"],
                order_by="modified desc",
                limit=min(int(arguments.get("limit", 20)), 100),
                ignore_permissions=True,
            ):
                items.append({"request_type": request_type, **dict(row)})
        return {"items": sorted(items, key=lambda row: str(row["modified"]), reverse=True)[:100]}
    if tool_name in {"retrieve_authorized_document", "search_policy"}:
        # Authoritative bytes remain in Nextcloud. This narrow OA boundary returns only
        # ACL-checked metadata; content retrieval is performed by the integration service.
        if tool_name == "search_policy":
            return {"items": [], "notice": "No approved policy snapshot matched the query."}
        doctype, name = _request(arguments, actor_sub)
        return {"request": _request_document(doctype, name), "content_included": False}
    if tool_name == "create_draft":
        request_type = str(arguments.get("request_type", ""))
        values = arguments.get("values", {})
        if request_type not in REQUEST_DOCTYPES or not isinstance(values, dict) or set(values) & PROTECTED_FIELDS:
            frappe.throw("OA_VALIDATION_FAILED: invalid draft", frappe.ValidationError)

        def create() -> dict[str, Any]:
            doc = frappe.get_doc(
                {
                    "doctype": REQUEST_DOCTYPES[request_type],
                    **values,
                    "requester_sub": actor_sub,
                    "department_id": profile.department_id,
                }
            ).insert(ignore_permissions=True)
            event_id = add_outbox_event(
                event_type="oa.request.created.v1",
                aggregate=doc,
                trace_id=str(uuid.uuid4()),
                data={"request_id": doc.request_id, "request_type": doc.doctype, "status": "DRAFT", "version": doc.version},
            )
            return {"request_id": doc.request_id, "request_type": request_type, "status": "DRAFT", "version": doc.version, "event_id": event_id}

        result = execute_once(
            scope="agent_tools.create_draft",
            key=idempotency_key_value,
            actor_sub=actor_sub,
            payload={"request_type": request_type, "values": values},
            operation=create,
        )
        return {**result.body, "idempotency_replayed": result.replayed}
    if tool_name == "attach_generated_report":
        doctype, name = _request(arguments, actor_sub)
        acl = resolve(doctype, name, actor_sub)
        if not acl.get("can_write"):
            frappe.throw("OA_PERMISSION_DENIED: write access required", frappe.PermissionError)
        # The integration boundary deliberately refuses pretending that metadata alone is a
        # file attachment. The caller must use the authenticated upload API with report bytes.
        return {"request_id": name, "status": "upload_required", "mutation_performed": False}
    frappe.throw("OA_TOOL_NOT_ALLOWED: unknown tool", frappe.PermissionError)
    return {}
