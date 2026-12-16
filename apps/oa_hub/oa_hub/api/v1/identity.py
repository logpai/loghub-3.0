from __future__ import annotations

import frappe

from oa_hub.api.v1.common import principal
from oa_hub.identity.jit import ROLE_MAP


@frappe.whitelist(methods=["GET"])
def me() -> dict[str, object]:
    profile = principal()
    inverse = {value: key for key, value in ROLE_MAP.items()}
    roles = sorted(inverse[role] for role in frappe.get_roles(profile.user) if role in inverse)
    return {
        "sub": profile.keycloak_sub,
        "display_name": profile.display_name,
        "department_id": profile.department_id,
        "department_path": profile.department_path,
        "manager_sub": profile.manager_sub or None,
        "roles": roles,
    }
