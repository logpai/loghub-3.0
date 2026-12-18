from __future__ import annotations

import uuid
from typing import Any

import frappe

from oa_hub.api.v1.requests import create
from oa_hub.identity.jit import IdentityClaims, sync_identity


def run(keycloak_sub: str) -> dict[str, Any]:
    """Create the synthetic service-account-owned draft used by the file E2E."""
    frappe.set_user("Administrator")
    profile = sync_identity(
        IdentityClaims.from_verified_token(
            {
                "sub": keycloak_sub,
                "preferred_username": "service-account-oa-integration-service",
                "email": "oa-keycloak-client@example.test",
                "name": "OA Keycloak File Test Client",
                "groups": ["/org/acme/technology"],
                "department_ids": ["PLATFORM"],
                "realm_access": {"roles": ["oa_employee", "oa_business_admin"]},
            }
        )
    )
    user = frappe.db.get_value("OA Employee Profile", profile, "user")
    frappe.set_user(user)
    request = create(
        "contract",
        {
            "contract_title": "Integrated WebDAV Upload Verification",
            "contract_type": "Services",
            "counterparty": "English Collaboration Supplier LLC",
            "summary": "Synthetic Phase 3 end-to-end file request.",
        },
        idempotency_key_value=str(uuid.uuid4()),
    )
    frappe.set_user("Administrator")
    frappe.db.commit()
    return request
