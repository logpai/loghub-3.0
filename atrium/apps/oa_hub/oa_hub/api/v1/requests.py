from __future__ import annotations

from typing import Any

import frappe

from oa_hub.api.v1.common import experiment_run_id, idempotency_key, principal, trace_id
from oa_hub.approval.service import submit as submit_domain
from oa_hub.approval.service import withdraw as withdraw_domain
from oa_hub.domain.idempotency import execute_once
from oa_hub.events import add_outbox_event


REQUEST_DOCTYPES = {
    "contract": "OA Contract Request",
    "expense": "OA Expense Request",
    "leave": "OA Leave Request",
}
PROTECTED_FIELDS = {
    "doctype",
    "name",
    "request_id",
    "requester_sub",
    "department_id",
    "business_status",
    "approval_instance",
    "version",
    "run_id",
    "is_deleted",
    "owner",
    "creation",
    "modified",
}


@frappe.whitelist(methods=["POST"])
def create(
    request_type: str,
    values: dict[str, Any] | str,
    expected_version: int = 0,
    idempotency_key_value: str | None = None,
) -> dict[str, Any]:
    if request_type not in REQUEST_DOCTYPES or int(expected_version) != 0:
        frappe.throw(
            "OA_VALIDATION_FAILED: invalid request type or initial version", frappe.ValidationError
        )
    if isinstance(values, str):
        values = frappe.parse_json(values)
    if not isinstance(values, dict) or set(values) & PROTECTED_FIELDS:
        frappe.throw(
            "OA_VALIDATION_FAILED: request contains protected fields", frappe.ValidationError
        )
    actor = principal()
    key = idempotency_key(idempotency_key_value)
    request_trace_id = trace_id()
    payload = {"request_type": request_type, "values": values, "expected_version": 0}

    def operation() -> dict[str, Any]:
        doc = frappe.get_doc(
            {
                "doctype": REQUEST_DOCTYPES[request_type],
                **values,
                "requester_sub": actor.keycloak_sub,
                "department_id": actor.department_id,
                "run_id": experiment_run_id(),
            }
        ).insert()
        event_id = add_outbox_event(
            event_type="oa.request.created.v1",
            aggregate=doc,
            trace_id=request_trace_id,
            data={
                "request_id": doc.request_id,
                "request_type": doc.doctype,
                "status": doc.business_status,
                "version": doc.version,
            },
        )
        return {
            "doctype": doc.doctype,
            "name": doc.name,
            "request_id": doc.request_id,
            "status": doc.business_status,
            "version": doc.version,
            "event_id": event_id,
        }

    result = execute_once(
        scope="requests.create",
        key=key,
        actor_sub=actor.keycloak_sub,
        payload=payload,
        operation=operation,
    )
    return {**result.body, "idempotency_replayed": result.replayed}


@frappe.whitelist(methods=["POST"])
def submit(
    doctype: str,
    name: str,
    expected_version: int,
    idempotency_key_value: str | None = None,
) -> dict[str, Any]:
    actor = principal()
    key = idempotency_key(idempotency_key_value)
    request_trace_id = trace_id()
    payload = {"doctype": doctype, "name": name, "expected_version": int(expected_version)}
    result = execute_once(
        scope="requests.submit",
        key=key,
        actor_sub=actor.keycloak_sub,
        payload=payload,
        operation=lambda: submit_domain(
            doctype,
            name,
            actor_sub=actor.keycloak_sub,
            expected_version=int(expected_version),
            trace_id=request_trace_id,
        ),
    )
    return {**result.body, "idempotency_replayed": result.replayed}


@frappe.whitelist(methods=["POST"])
def withdraw(
    doctype: str,
    name: str,
    expected_version: int,
    idempotency_key_value: str | None = None,
) -> dict[str, Any]:
    actor = principal()
    key = idempotency_key(idempotency_key_value)
    request_trace_id = trace_id()
    payload = {"doctype": doctype, "name": name, "expected_version": int(expected_version)}
    result = execute_once(
        scope="requests.withdraw",
        key=key,
        actor_sub=actor.keycloak_sub,
        payload=payload,
        operation=lambda: withdraw_domain(
            doctype,
            name,
            actor_sub=actor.keycloak_sub,
            expected_version=int(expected_version),
            trace_id=request_trace_id,
        ),
    )
    return {**result.body, "idempotency_replayed": result.replayed}
