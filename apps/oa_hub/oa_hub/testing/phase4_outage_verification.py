from __future__ import annotations

import uuid
from typing import Any

import frappe

from oa_hub.api.v1.approvals import act
from oa_hub.api.v1.requests import create, submit
from oa_hub.testing.phase1_verification import ALICE_SUB, BOB_SUB


def create_and_approve(label: str) -> dict[str, Any]:
    """Commit a request submission and manager approval while a dependency is unavailable."""
    alice = frappe.db.get_value("OA Employee Profile", ALICE_SUB, "user")
    bob = frappe.db.get_value("OA Employee Profile", BOB_SUB, "user")
    if not alice or not bob:
        raise AssertionError("Phase 1 identities are required")
    frappe.set_user(alice)
    created = create(
        "contract",
        {
            "contract_title": f"{label} Recovery Contract",
            "contract_type": "Services",
            "counterparty": "Resilient Supplier LLC",
            "amount": 25,
            "summary": f"English {label.lower()} recovery verification",
        },
        idempotency_key_value=str(uuid.uuid4()),
    )
    submitted = submit(
        str(created["doctype"]),
        str(created["name"]),
        int(created["version"]),
        idempotency_key_value=str(uuid.uuid4()),
    )
    task = frappe.get_all(
        "OA Approval Task",
        filters={"instance": submitted["approval_instance"], "state": "PENDING"},
        fields=["name", "approver_sub"],
        limit=1,
        ignore_permissions=True,
    )[0]
    if task.approver_sub != BOB_SUB:
        raise AssertionError("recovery test task was not assigned to the direct manager")
    frappe.set_user(bob)
    approved = act(
        task.name,
        "APPROVE",
        int(submitted["version"]),
        comment=f"{label} outage approval completed.",
        idempotency_key_value=str(uuid.uuid4()),
    )
    frappe.set_user("Administrator")
    event_ids = frappe.get_all(
        "OA Outbox Event",
        filters={"aggregate_id": created["name"]},
        pluck="event_id",
        order_by="creation asc",
        ignore_permissions=True,
    )
    frappe.db.commit()
    return {
        "name": created["name"],
        "request_id": created["request_id"],
        "status": approved["status"],
        "version": approved["version"],
        "event_ids": event_ids,
    }
