from __future__ import annotations

import frappe


BUSINESS_ADMIN_ROLE = "OA Business Admin"
APPROVER_ROLES = {"OA Manager", "OA HR", "OA Finance", "OA Legal"}


def _profile(user: str) -> dict[str, str] | None:
    return frappe.db.get_value(
        "OA Employee Profile",
        {"user": user, "active": 1},
        ["keycloak_sub", "department_id"],
        as_dict=True,
    )


def _request_query(doctype: str, user: str | None = None) -> str:
    user = user or frappe.session.user
    if user == "Administrator" or BUSINESS_ADMIN_ROLE in frappe.get_roles(user):
        return ""
    profile = _profile(user)
    if not profile:
        return "1=0"
    sub = frappe.db.escape(profile["keycloak_sub"])
    department = frappe.db.escape(profile["department_id"])
    table = f"`tab{doctype}`"
    roles = set(frappe.get_roles(user))
    participation = _participation_sql(table, sub, roles)
    if roles & APPROVER_ROLES:
        return (
            f"({table}.`requester_sub`={sub} OR {table}.`department_id`={department} "
            f"OR {participation})"
        )
    return f"({table}.`requester_sub`={sub} OR {participation})"


def _participation_sql(request_table: str, sub: str, roles: set[str]) -> str:
    candidate_roles = sorted(roles & APPROVER_ROLES)
    role_sql = ",".join(frappe.db.escape(role) for role in candidate_roles) or "NULL"
    return (
        "EXISTS (SELECT 1 FROM `tabOA Approval Task` oat "
        f"WHERE oat.`instance`={request_table}.`approval_instance` "
        f"AND (oat.`approver_sub`={sub} OR oat.`candidate_role` IN ({role_sql})))"
    )


def contract_query(user: str | None = None) -> str:
    return _request_query("OA Contract Request", user)


def expense_query(user: str | None = None) -> str:
    return _request_query("OA Expense Request", user)


def leave_query(user: str | None = None) -> str:
    return _request_query("OA Leave Request", user)


def request_permission(
    doc: object, user: str | None = None, permission_type: str | None = None
) -> bool:
    user = user or frappe.session.user
    roles = set(frappe.get_roles(user))
    if user == "Administrator" or BUSINESS_ADMIN_ROLE in roles:
        return True
    profile = _profile(user)
    if not profile:
        return False
    if permission_type == "create":
        return "OA Employee" in roles
    if permission_type in {"write", "delete", "submit", "cancel"}:
        return bool(
            getattr(doc, "requester_sub", None) == profile["keycloak_sub"]
            and getattr(doc, "business_status", None) in {None, "DRAFT", "CHANGES_REQUESTED"}
        )
    if getattr(doc, "requester_sub", None) == profile["keycloak_sub"]:
        return True
    if getattr(doc, "approval_instance", None):
        participation = frappe.db.exists(
            "OA Approval Task",
            {
                "instance": doc.approval_instance,
                "approver_sub": profile["keycloak_sub"],
            },
        ) or bool(
            roles & APPROVER_ROLES
            and frappe.db.exists(
                "OA Approval Task",
                {
                    "instance": doc.approval_instance,
                    "candidate_role": ["in", sorted(roles & APPROVER_ROLES)],
                },
            )
        )
        if participation:
            return True
    return bool(
        roles & APPROVER_ROLES and getattr(doc, "department_id", None) == profile["department_id"]
    )


def task_query(user: str | None = None) -> str:
    user = user or frappe.session.user
    if user == "Administrator" or BUSINESS_ADMIN_ROLE in frappe.get_roles(user):
        return ""
    profile = _profile(user)
    if not profile:
        return "1=0"
    sub = frappe.db.escape(profile["keycloak_sub"])
    roles = sorted(set(frappe.get_roles(user)) & APPROVER_ROLES)
    role_sql = ",".join(frappe.db.escape(role) for role in roles) or "NULL"
    return f"(`tabOA Approval Task`.`approver_sub`={sub} OR `tabOA Approval Task`.`candidate_role` IN ({role_sql}))"


def task_permission(
    doc: object, user: str | None = None, permission_type: str | None = None
) -> bool:
    if permission_type not in {None, "read"}:
        return False
    user = user or frappe.session.user
    roles = set(frappe.get_roles(user))
    if user == "Administrator" or BUSINESS_ADMIN_ROLE in roles:
        return True
    profile = _profile(user)
    return bool(
        profile
        and (
            getattr(doc, "approver_sub", None) == profile["keycloak_sub"]
            or getattr(doc, "candidate_role", None) in roles
        )
    )
