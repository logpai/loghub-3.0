from __future__ import annotations

from typing import Any

import frappe

from oa_hub.api.v1.common import idempotency_key, principal, trace_id
from oa_hub.approval.service import act as act_domain
from oa_hub.domain.idempotency import execute_once


@frappe.whitelist(methods=["GET"])
def list_tasks(limit: int = 50) -> list[dict[str, Any]]:
    actor = principal()
    roles = set(frappe.get_roles(actor.user))
    tasks = frappe.get_all(
        "OA Approval Task",
        filters={"state": ["in", ["PENDING", "CLAIMED"]]},
        fields=[
            "name",
            "instance",
            "sequence",
            "step_code",
            "approver_sub",
            "candidate_role",
            "candidate_group",
            "state",
            "due_at",
        ],
        order_by="due_at asc",
        limit=min(max(int(limit), 1), 100),
        ignore_permissions=True,
    )
    return [
        dict(task)
        for task in tasks
        if task.approver_sub == actor.keycloak_sub
        or (task.candidate_role and task.candidate_role in roles)
        or (
            task.candidate_group
            and task.candidate_group != "REQUESTER"
            and actor.department_path.startswith(task.candidate_group)
        )
    ]


@frappe.whitelist(methods=["POST"])
def act(
    task_id: str,
    action: str,
    expected_request_version: int,
    comment: str = "",
    delegate_sub: str | None = None,
    idempotency_key_value: str | None = None,
) -> dict[str, Any]:
    actor = principal()
    key = idempotency_key(idempotency_key_value)
    request_trace_id = trace_id()
    payload = {
        "task_id": task_id,
        "action": action,
        "expected_request_version": int(expected_request_version),
        "comment": comment,
        "delegate_sub": delegate_sub,
    }
    result = execute_once(
        scope="approvals.act",
        key=key,
        actor_sub=actor.keycloak_sub,
        payload=payload,
        operation=lambda: act_domain(
            task_id,
            action,
            actor_sub=actor.keycloak_sub,
            expected_version=int(expected_request_version),
            trace_id=request_trace_id,
            comment=comment,
            delegate_sub=delegate_sub,
        ),
    )
    return {**result.body, "idempotency_replayed": result.replayed}
