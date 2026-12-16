from __future__ import annotations

from datetime import date
from typing import Any

import frappe

from oa_hub.identity.jit import IdentityClaims, sync_identity


ALICE_SUB = "phase1-alice-sub"
BOB_SUB = "phase1-bob-sub"
PLATFORM_ADMIN_SUB = "phase1-platform-admin-sub"


def _claims(
    *,
    sub: str,
    username: str,
    email: str,
    name: str,
    department: str,
    roles: list[str],
    manager_sub: str = "",
) -> IdentityClaims:
    return IdentityClaims.from_verified_token(
        {
            "sub": sub,
            "preferred_username": username,
            "email": email,
            "name": name,
            "groups": [f"/org/acme/{department.lower()}"],
            "department_ids": [department],
            "realm_access": {"roles": roles},
            "manager_sub": manager_sub,
        }
    )


def _delete_requests(requester_sub: str) -> None:
    for doctype in ("OA Contract Request", "OA Expense Request", "OA Leave Request"):
        for name in frappe.get_all(
            doctype,
            filters={"requester_sub": requester_sub},
            pluck="name",
            ignore_permissions=True,
        ):
            frappe.delete_doc(doctype, name, ignore_permissions=True, force=True)


def run() -> dict[str, Any]:
    """Exercise Phase 1 against the real MariaDB-backed Frappe site."""
    frappe.set_user("Administrator")
    _delete_requests(ALICE_SUB)

    alice_profile = sync_identity(
        _claims(
            sub=ALICE_SUB,
            username="alice.phase1",
            email="alice.phase1@example.test",
            name="Alice Phase One",
            department="LEGAL",
            roles=["oa_employee"],
            manager_sub=BOB_SUB,
        )
    )
    alice_user = frappe.db.get_value("OA Employee Profile", alice_profile, "user")

    # The email can change in Keycloak without creating a second OA identity.
    alice_profile_after_change = sync_identity(
        _claims(
            sub=ALICE_SUB,
            username="alice.renamed",
            email="alice.renamed@example.test",
            name="Alice Renamed",
            department="LEGAL",
            roles=["oa_employee"],
            manager_sub=BOB_SUB,
        )
    )
    if alice_profile_after_change != alice_profile:
        raise AssertionError("stable subject created a second employee profile")

    bob_profile = sync_identity(
        _claims(
            sub=BOB_SUB,
            username="bob.phase1",
            email="bob.phase1@example.test",
            name="Bob Manager",
            department="LEGAL",
            roles=["oa_employee", "oa_manager"],
        )
    )
    bob_user = frappe.db.get_value("OA Employee Profile", bob_profile, "user")
    platform_profile = sync_identity(
        _claims(
            sub=PLATFORM_ADMIN_SUB,
            username="platform.phase1",
            email="platform.phase1@example.test",
            name="Platform Administrator",
            department="PLATFORM",
            roles=["oa_platform_admin"],
        )
    )
    platform_user = frappe.db.get_value("OA Employee Profile", platform_profile, "user")

    frappe.set_user(alice_user)
    contract = frappe.get_doc(
        {
            "doctype": "OA Contract Request",
            "contract_title": "English Phase One Contract",
            "contract_type": "Services",
            "counterparty": "Example Supplier LLC",
            "requester_sub": ALICE_SUB,
            "department_id": "LEGAL",
        }
    ).insert()
    expense = frappe.get_doc(
        {
            "doctype": "OA Expense Request",
            "reimbursement_title": "English Phase One Travel",
            "expense_date": date(2026, 8, 1),
            "expense_category": "Travel",
            "expense_lines": [
                {
                    "expense_date": date(2026, 8, 1),
                    "category": "Transport",
                    "description": "Rail ticket",
                    "amount": 80,
                },
                {
                    "expense_date": date(2026, 8, 1),
                    "category": "Transport",
                    "description": "Airport transfer",
                    "amount": 38,
                },
            ],
            "total_amount": 999,
            "requester_sub": ALICE_SUB,
            "department_id": "LEGAL",
        }
    ).insert()
    if float(expense.total_amount) != 118.0:
        raise AssertionError("expense total was not recalculated on the server")

    leave = frappe.get_doc(
        {
            "doctype": "OA Leave Request",
            "leave_type": "Annual Leave",
            "start_date": date(2026, 8, 10),
            "end_date": date(2026, 8, 12),
            "reason": "Family travel",
            "requester_sub": ALICE_SUB,
            "department_id": "LEGAL",
        }
    ).insert()
    if float(leave.number_of_days) != 3.0:
        raise AssertionError("leave duration was not calculated on the server")

    direct_status_change_blocked = False
    contract.business_status = "APPROVED"
    try:
        contract.save()
    except frappe.ValidationError:
        direct_status_change_blocked = True
        contract.reload()
    if not direct_status_change_blocked:
        raise AssertionError("direct business status change was accepted")

    overlap_blocked = False
    try:
        frappe.get_doc(
            {
                "doctype": "OA Leave Request",
                "leave_type": "Annual Leave",
                "start_date": date(2026, 8, 12),
                "end_date": date(2026, 8, 13),
                "reason": "Overlapping request",
                "requester_sub": ALICE_SUB,
                "department_id": "LEGAL",
            }
        ).insert()
    except frappe.ValidationError:
        overlap_blocked = True
    if not overlap_blocked:
        raise AssertionError("overlapping active leave request was accepted")

    frappe.set_user(bob_user)
    manager_can_read = bool(frappe.has_permission("OA Contract Request", doc=contract))
    frappe.set_user(platform_user)
    platform_admin_can_read = bool(frappe.has_permission("OA Contract Request", doc=contract))
    if not manager_can_read or platform_admin_can_read:
        raise AssertionError("department or platform/business admin permission separation failed")

    frappe.set_user("Administrator")
    frappe.db.commit()
    return {
        "identity": {
            "stable_profile": alice_profile,
            "user": alice_user,
            "display_name": frappe.db.get_value(
                "OA Employee Profile", alice_profile, "display_name"
            ),
        },
        "documents": {
            "contract": contract.name,
            "expense": expense.name,
            "expense_total": float(expense.total_amount),
            "leave": leave.name,
            "leave_days": float(leave.number_of_days),
        },
        "guards": {
            "direct_status_change_blocked": direct_status_change_blocked,
            "overlap_blocked": overlap_blocked,
            "manager_same_department_can_read": manager_can_read,
            "platform_admin_cannot_read_business_record": not platform_admin_can_read,
        },
    }
