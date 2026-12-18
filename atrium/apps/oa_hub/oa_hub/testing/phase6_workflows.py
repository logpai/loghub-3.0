from __future__ import annotations

from datetime import date, timedelta
import os
from typing import Any
import uuid

import frappe

from oa_hub.api.v1.approvals import act
from oa_hub.api.v1.requests import create, submit
from oa_hub.identity.jit import IdentityClaims, sync_identity
from oa_hub.testing.phase1_verification import ALICE_SUB, BOB_SUB


FINANCE_SUB = "phase6-finance-sub"
HR_SUB = "phase6-hr-sub"


def _identity(sub: str, username: str, display_name: str, roles: list[str]) -> str:
    profile = sync_identity(
        IdentityClaims.from_verified_token(
            {
                "sub": sub,
                "preferred_username": username,
                "email": f"{username}@example.test",
                "name": display_name,
                "groups": ["/org/acme/legal"],
                "department_ids": ["LEGAL"],
                "realm_access": {"roles": roles},
            }
        )
    )
    return str(frappe.db.get_value("OA Employee Profile", profile, "user"))


def _approve(instance: str, users: dict[str, str]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    while True:
        tasks = frappe.get_all(
            "OA Approval Task",
            filters={"instance": instance, "state": ["in", ["PENDING", "CLAIMED"]]},
            fields=["name", "approver_sub", "candidate_role"],
            ignore_permissions=True,
        )
        if not tasks:
            break
        if len(tasks) != 1:
            raise AssertionError("phase 6 workflow expected one sequential approval task")
        task = tasks[0]
        actor_sub = str(task.approver_sub or "")
        if not actor_sub:
            actor_sub = {
                "OA Finance": FINANCE_SUB,
                "OA HR": HR_SUB,
            }.get(str(task.candidate_role), "")
        if actor_sub not in users:
            raise AssertionError(f"no synthetic actor for approval task {task.name}")
        target = frappe.db.get_value(
            "OA Approval Instance", instance, ["target_doctype", "target_name"], as_dict=True
        )
        request = frappe.get_doc(target.target_doctype, target.target_name)
        frappe.set_user(users[actor_sub])
        result = act(
            str(task.name),
            "APPROVE",
            int(request.version),
            comment="Phase 6 acceptance approval completed.",
            idempotency_key_value=str(uuid.uuid4()),
        )
    return result


def run() -> dict[str, Any]:
    """Complete the Expense and Leave workflows with a trusted experiment run ID."""
    run_id = str(uuid.UUID(os.environ["OA_RUN_ID"]))
    frappe.set_user("Administrator")
    users = {
        ALICE_SUB: _identity(
            ALICE_SUB, "alice.phase6", "Alice Phase Six", ["oa_employee"]
        ),
        BOB_SUB: _identity(
            BOB_SUB, "bob.phase6", "Bob Phase Six Manager", ["oa_employee", "oa_manager"]
        ),
        FINANCE_SUB: _identity(
            FINANCE_SUB,
            "finance.phase6",
            "Frank Finance",
            ["oa_employee", "oa_finance"],
        ),
        HR_SUB: _identity(
            HR_SUB, "hr.phase6", "Helen Human Resources", ["oa_employee", "oa_hr"]
        ),
    }
    bob_profile = frappe.get_doc("OA Employee Profile", BOB_SUB)
    alice_profile = frappe.get_doc("OA Employee Profile", ALICE_SUB)
    alice_profile.manager_sub = BOB_SUB
    alice_profile.save(ignore_permissions=True)
    bob_profile.save(ignore_permissions=True)

    frappe.set_user(users[ALICE_SUB])
    expense = create(
        "expense",
        {
            "reimbursement_title": "Phase 6 Customer Visit Expense",
            "expense_date": "2026-08-08",
            "expense_category": "Travel",
            "currency": "USD",
            "expense_lines": [
                {
                    "expense_date": "2026-08-08",
                    "category": "Transport",
                    "description": "Synthetic laboratory train fare",
                    "amount": 125,
                }
            ],
        },
        idempotency_key_value=str(uuid.uuid4()),
    )
    expense_submit = submit(
        str(expense["doctype"]),
        str(expense["name"]),
        int(expense["version"]),
        idempotency_key_value=str(uuid.uuid4()),
    )
    expense_result = _approve(str(expense_submit["approval_instance"]), users)

    start = date(2030, 1, 1)
    while frappe.db.exists(
        "OA Leave Request",
        {"requester_sub": ALICE_SUB, "start_date": ["<=", start], "end_date": [">=", start]},
    ):
        start += timedelta(days=3)
    frappe.set_user(users[ALICE_SUB])
    leave = create(
        "leave",
        {
            "leave_type": "Annual Leave",
            "start_date": start.isoformat(),
            "end_date": (start + timedelta(days=1)).isoformat(),
            "reason": "Phase 6 synthetic workflow acceptance",
        },
        idempotency_key_value=str(uuid.uuid4()),
    )
    leave_submit = submit(
        str(leave["doctype"]),
        str(leave["name"]),
        int(leave["version"]),
        idempotency_key_value=str(uuid.uuid4()),
    )
    leave_result = _approve(str(leave_submit["approval_instance"]), users)
    frappe.set_user("Administrator")

    results = []
    for created, approved in ((expense, expense_result), (leave, leave_result)):
        document = frappe.get_doc(str(created["doctype"]), str(created["name"]))
        if document.business_status != "APPROVED" or document.run_id != run_id:
            raise AssertionError("workflow did not reach APPROVED with the experiment run ID")
        event_run_ids = {
            frappe.parse_json(value).get("run_id")
            for value in frappe.get_all(
                "OA Outbox Event",
                filters={"aggregate_id": document.name},
                pluck="payload_json",
                ignore_permissions=True,
            )
        }
        if event_run_ids != {run_id}:
            raise AssertionError("workflow CloudEvents lost the experiment run ID")
        results.append(
            {
                "doctype": document.doctype,
                "name": document.name,
                "status": approved["status"],
                "version": approved["version"],
            }
        )
    frappe.db.commit()
    return {"run_id": run_id, "workflows": results}
