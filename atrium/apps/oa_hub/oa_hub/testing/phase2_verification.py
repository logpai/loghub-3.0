from __future__ import annotations

import uuid
from typing import Any

import frappe

from oa_hub.api.v1.approvals import act
from oa_hub.api.v1.requests import create, submit, withdraw
from oa_hub.domain.state_machine import DomainConflict
from oa_hub.identity.jit import IdentityClaims, sync_identity
from oa_hub.testing.phase1_verification import ALICE_SUB, BOB_SUB


CAROL_SUB = "phase2-carol-legal-sub"


def _identity(
    sub: str,
    username: str,
    email: str,
    name: str,
    roles: list[str],
    manager_sub: str = "",
) -> str:
    profile_name = sync_identity(
        IdentityClaims.from_verified_token(
            {
                "sub": sub,
                "preferred_username": username,
                "email": email,
                "name": name,
                "groups": ["/org/acme/legal"],
                "department_ids": ["LEGAL"],
                "manager_sub": manager_sub,
                "realm_access": {"roles": roles},
            }
        )
    )
    return str(frappe.db.get_value("OA Employee Profile", profile_name, "user"))


def _one_open_task(instance: str) -> Any:
    rows = frappe.get_all(
        "OA Approval Task",
        filters={"instance": instance, "state": ["in", ["PENDING", "CLAIMED"]]},
        fields=["name", "approver_sub", "candidate_role", "step_code"],
        ignore_permissions=True,
    )
    if len(rows) != 1:
        raise AssertionError(f"expected one open task, found {len(rows)}")
    return rows[0]


def run() -> dict[str, Any]:
    """Run a real, idempotent contract approval through the Frappe API layer."""
    frappe.set_user("Administrator")
    bob_user = _identity(
        BOB_SUB,
        "bob.phase1",
        "bob.phase1@example.test",
        "Bob Manager",
        ["oa_employee", "oa_manager"],
    )
    alice_user = _identity(
        ALICE_SUB,
        "alice.phase1",
        "alice.phase1@example.test",
        "Alice Requester",
        ["oa_employee"],
        manager_sub=BOB_SUB,
    )
    carol_user = _identity(
        CAROL_SUB,
        "carol.phase2",
        "carol.phase2@example.test",
        "Carol Legal",
        ["oa_employee", "oa_legal"],
    )

    create_key = str(uuid.uuid4())
    frappe.set_user(alice_user)
    created = create(
        "contract",
        {
            "contract_title": "Approval Engine Verification Contract",
            "contract_type": "Services",
            "counterparty": "English Test Supplier LLC",
            "amount": 100,
        },
        idempotency_key_value=create_key,
    )
    replay = create(
        "contract",
        {
            "contract_title": "Approval Engine Verification Contract",
            "contract_type": "Services",
            "counterparty": "English Test Supplier LLC",
            "amount": 100,
        },
        idempotency_key_value=create_key,
    )
    if replay["name"] != created["name"] or not replay["idempotency_replayed"]:
        raise AssertionError("create idempotency replay failed")
    conflict_blocked = False
    try:
        create(
            "contract",
            {
                "contract_title": "Changed payload",
                "contract_type": "Services",
                "counterparty": "English Test Supplier LLC",
            },
            idempotency_key_value=create_key,
        )
    except DomainConflict:
        conflict_blocked = True
    if not conflict_blocked:
        raise AssertionError("idempotency key reuse with changed payload was accepted")

    submit_key = str(uuid.uuid4())
    submitted = submit(
        created["doctype"],
        created["name"],
        created["version"],
        idempotency_key_value=submit_key,
    )
    submit_replay = submit(
        created["doctype"],
        created["name"],
        created["version"],
        idempotency_key_value=submit_key,
    )
    if (
        submit_replay["version"] != submitted["version"]
        or not submit_replay["idempotency_replayed"]
    ):
        raise AssertionError("submit idempotency replay failed")

    task = _one_open_task(submitted["approval_instance"])
    if task.approver_sub != BOB_SUB:
        raise AssertionError("direct manager task was not assigned from stable subject mapping")
    frappe.set_user(bob_user)
    manager_result = act(
        task.name,
        "APPROVE",
        submitted["version"],
        comment="Manager approval completed.",
        idempotency_key_value=str(uuid.uuid4()),
    )

    task = _one_open_task(submitted["approval_instance"])
    if task.candidate_role != "OA Legal":
        raise AssertionError("Legal role task was not activated")
    frappe.set_user(carol_user)
    legal_result = act(
        task.name,
        "APPROVE",
        manager_result["version"],
        comment="Legal terms confirmed.",
        idempotency_key_value=str(uuid.uuid4()),
    )

    task = _one_open_task(submitted["approval_instance"])
    if task.approver_sub != ALICE_SUB:
        raise AssertionError("requester confirmation was not assigned to the requester")
    frappe.set_user(alice_user)
    final_result = act(
        task.name,
        "APPROVE",
        legal_result["version"],
        comment="Approved version confirmed.",
        idempotency_key_value=str(uuid.uuid4()),
    )
    request = frappe.get_doc(created["doctype"], created["name"])
    if request.business_status != "APPROVED" or int(request.version) != 6:
        raise AssertionError("contract approval did not reach the expected terminal version")

    action_count = frappe.db.count(
        "OA Approval Action", {"instance": submitted["approval_instance"]}
    )
    outbox_count = frappe.db.count("OA Outbox Event", {"aggregate_id": created["name"]})
    if action_count != 5 or outbox_count != 9:
        raise AssertionError("approval audit or outbox records are incomplete")

    template = frappe.get_doc("OA Approval Template", "TPL-CONTRACT-1")
    template.condition_json = '{"changed": true}'
    template_immutable = False
    try:
        template.save(ignore_permissions=True)
    except frappe.ValidationError:
        template_immutable = True
        template.reload()
    if not template_immutable:
        raise AssertionError("a used template was modified in place")

    # Delegation, change request, editable-version increment, resubmission and withdrawal.
    frappe.set_user(alice_user)
    leave_created = create(
        "leave",
        {
            "leave_type": "Annual Leave",
            "start_date": "2026-09-14",
            "end_date": "2026-09-15",
            "reason": "Delegation and revision verification",
        },
        idempotency_key_value=str(uuid.uuid4()),
    )
    leave_submitted = submit(
        leave_created["doctype"],
        leave_created["name"],
        leave_created["version"],
        idempotency_key_value=str(uuid.uuid4()),
    )
    leave_task = _one_open_task(leave_submitted["approval_instance"])
    frappe.set_user(bob_user)
    delegated = act(
        leave_task.name,
        "DELEGATE",
        leave_submitted["version"],
        delegate_sub=CAROL_SUB,
        comment="Delegated during planned absence.",
        idempotency_key_value=str(uuid.uuid4()),
    )
    delegated_task = _one_open_task(leave_submitted["approval_instance"])
    if delegated_task.approver_sub != CAROL_SUB:
        raise AssertionError("delegation did not create a task for the selected stable subject")
    frappe.set_user(carol_user)
    change_result = act(
        delegated_task.name,
        "REQUEST_CHANGES",
        delegated["version"],
        comment="Please clarify the handover plan.",
        idempotency_key_value=str(uuid.uuid4()),
    )
    frappe.set_user(alice_user)
    leave = frappe.get_doc(leave_created["doctype"], leave_created["name"])
    leave.reason = "Family travel; handover confirmed with the Legal operations team."
    leave.save()
    if int(leave.version) != int(change_result["version"]) + 1:
        raise AssertionError("requester edit did not increment the business version")
    resubmitted = submit(
        leave.doctype,
        leave.name,
        leave.version,
        idempotency_key_value=str(uuid.uuid4()),
    )
    withdrawn = withdraw(
        leave.doctype,
        leave.name,
        resubmitted["version"],
        idempotency_key_value=str(uuid.uuid4()),
    )
    if withdrawn["status"] != "WITHDRAWN":
        raise AssertionError("resubmitted request could not be withdrawn before approval")

    frappe.set_user("Administrator")
    frappe.db.commit()
    return {
        "request": {
            "doctype": request.doctype,
            "name": request.name,
            "request_id": request.request_id,
            "status": request.business_status,
            "version": request.version,
        },
        "approval_instance": submitted["approval_instance"],
        "action_count": action_count,
        "outbox_count": outbox_count,
        "guards": {
            "create_replayed": replay["idempotency_replayed"],
            "submit_replayed": submit_replay["idempotency_replayed"],
            "idempotency_conflict_blocked": conflict_blocked,
            "template_immutable_after_use": template_immutable,
        },
        "final_action": final_result["action_id"],
        "revision_flow": {
            "delegated_task": delegated_task.name,
            "changes_version": change_result["version"],
            "resubmitted_instance": resubmitted["approval_instance"],
            "final_status": withdrawn["status"],
            "final_version": withdrawn["version"],
        },
    }
