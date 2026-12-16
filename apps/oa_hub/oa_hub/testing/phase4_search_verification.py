from __future__ import annotations

from typing import Any

import frappe

from oa_hub.identity.jit import IdentityClaims, sync_identity


ALICE_SUB = "phase1-alice-sub"
DAVE_SUB = "phase4-dave-sub"
TITLE = "Shared Vendor Renewal"


def _ensure_dave() -> str:
    return sync_identity(
        IdentityClaims.from_verified_token(
            {
                "sub": DAVE_SUB,
                "preferred_username": "dave.phase4",
                "email": "dave.phase4@example.test",
                "name": "Dave Technology",
                "groups": ["/org/acme/technology"],
                "department_ids": ["TECHNOLOGY"],
                "realm_access": {"roles": ["oa_employee"]},
            }
        )
    )


def _contract_for(sub: str, department: str) -> str:
    existing = frappe.db.get_value(
        "OA Contract Request",
        {"requester_sub": sub, "contract_title": TITLE},
        "name",
    )
    if existing:
        return str(existing)
    profile = frappe.get_doc("OA Employee Profile", sub)
    frappe.set_user(profile.user)
    contract = frappe.get_doc(
        {
            "doctype": "OA Contract Request",
            "contract_title": TITLE,
            "contract_type": "Services",
            "counterparty": "Common Supplier LLC",
            "summary": f"{department.title()} department renewal",
            "requester_sub": sub,
            "department_id": department,
        }
    ).insert()
    return str(contract.name)


def run() -> dict[str, Any]:
    """Seed two same-title contracts in unrelated departments for ACL tests."""
    frappe.set_user("Administrator")
    _ensure_dave()
    legal = _contract_for(ALICE_SUB, "LEGAL")
    technology = _contract_for(DAVE_SUB, "TECHNOLOGY")
    frappe.set_user("Administrator")
    frappe.db.commit()
    return {"title": TITLE, "legal": legal, "technology": technology, "dave_sub": DAVE_SUB}
