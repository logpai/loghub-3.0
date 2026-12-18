from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
import importlib
from typing import Any


ROLE_MAP = {
    "oa_employee": "OA Employee",
    "oa_manager": "OA Manager",
    "oa_hr": "OA HR",
    "oa_finance": "OA Finance",
    "oa_legal": "OA Legal",
    "oa_procurement": "OA Procurement",
    "oa_seal_admin": "OA Seal Admin",
    "oa_auditor": "OA Auditor",
    "oa_platform_admin": "OA Platform Admin",
    "oa_business_admin": "OA Business Admin",
}


@dataclass(frozen=True, slots=True)
class IdentityClaims:
    sub: str
    preferred_username: str
    email: str
    display_name: str
    groups: tuple[str, ...]
    department_ids: tuple[str, ...]
    roles: frozenset[str]
    manager_sub: str = ""
    enabled: bool = True

    @classmethod
    def from_verified_token(cls, claims: dict[str, Any]) -> IdentityClaims:
        required = ("sub", "preferred_username", "email", "groups", "department_ids")
        missing = [key for key in required if not claims.get(key)]
        if missing:
            raise ValueError(f"OA_TOKEN_INVALID: missing claims: {', '.join(missing)}")
        realm_access = claims.get("realm_access") or {}
        roles = realm_access.get("roles") or []
        if not isinstance(roles, list) or not isinstance(claims["groups"], list):
            raise ValueError("OA_TOKEN_INVALID: roles and groups must be arrays")
        return cls(
            sub=str(claims["sub"]),
            preferred_username=str(claims["preferred_username"]),
            email=str(claims["email"]),
            display_name=str(claims.get("name") or claims["preferred_username"]),
            groups=tuple(str(value) for value in claims["groups"]),
            department_ids=tuple(str(value) for value in claims["department_ids"]),
            roles=frozenset(str(value) for value in roles if value in ROLE_MAP),
            manager_sub=str(claims.get("manager_sub") or ""),
            enabled=bool(claims.get("enabled", True)),
        )


def _department_path(claims: IdentityClaims) -> str:
    return next((group for group in claims.groups if group.startswith("/org/")), "")


def _user_roles(claims: IdentityClaims) -> list[str]:
    return sorted({ROLE_MAP[role] for role in claims.roles} | {"Desk User"})


def sync_identity(claims: IdentityClaims) -> str:
    """Upsert a Frappe user/profile using only stable Keycloak ``sub`` as identity."""
    frappe: Any = importlib.import_module("frappe")

    profile_name = frappe.db.get_value("OA Employee Profile", {"keycloak_sub": claims.sub}, "name")
    if profile_name:
        profile = frappe.get_doc("OA Employee Profile", profile_name)
        user = frappe.get_doc("User", profile.user)
    else:
        if frappe.db.exists("User", claims.email):
            raise ValueError("OA_IDENTITY_CONFLICT: email belongs to another identity")
        user = frappe.get_doc(
            {
                "doctype": "User",
                "email": claims.email,
                "first_name": claims.display_name,
                "enabled": 1 if claims.enabled else 0,
                "send_welcome_email": 0,
                "user_type": "System User",
                "roles": [{"role": role} for role in _user_roles(claims)],
            }
        ).insert(ignore_permissions=True)
        profile = frappe.get_doc(
            {
                "doctype": "OA Employee Profile",
                "user": user.name,
                "keycloak_sub": claims.sub,
            }
        )

    user.first_name = claims.display_name
    user.enabled = 1 if claims.enabled else 0
    existing_roles = {row.role for row in user.roles}
    desired_roles = set(_user_roles(claims))
    if existing_roles != desired_roles:
        user.set("roles", [{"role": role} for role in sorted(desired_roles)])
    user.save(ignore_permissions=True)

    profile.display_name = claims.display_name
    profile.department_id = claims.department_ids[0] if claims.department_ids else ""
    profile.department_path = _department_path(claims)
    profile.manager_sub = claims.manager_sub
    profile.active = 1 if claims.enabled else 0
    profile.last_identity_sync_at = datetime.now(UTC).replace(tzinfo=None)
    if profile.is_new():
        profile.insert(ignore_permissions=True)
    else:
        profile.save(ignore_permissions=True)
    return str(profile.name)
