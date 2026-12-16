from __future__ import annotations

import os

import frappe


ROLE_DESCRIPTIONS = {
    "OA Employee": "Ordinary OA employee",
    "OA Manager": "Department manager and approver",
    "OA HR": "HR approver",
    "OA Finance": "Finance approver",
    "OA Legal": "Legal approver",
    "OA Procurement": "Procurement approver",
    "OA Seal Admin": "Corporate seal administrator",
    "OA Auditor": "Read-only OA auditor",
    "OA Platform Admin": "Platform operator without implicit business access",
    "OA Business Admin": "OA workflow and dictionary administrator",
    "OA AI User": "Use approved informational and draft assistants",
    "OA AI Builder": "Configure unpublished lab workflows",
    "OA AI Reviewer": "Review prompts, knowledge grants, and tool policies",
    "OA AI Operator": "Operate AI infrastructure without business-data authority",
    "OA AI Security": "Approve isolated vulnerability reproductions",
}


def ensure_roles() -> None:
    for role, description in ROLE_DESCRIPTIONS.items():
        if frappe.db.exists("Role", role):
            continue
        frappe.get_doc(
            {"doctype": "Role", "role_name": role, "desk_access": 1, "description": description}
        ).insert(ignore_permissions=True)


DEFAULT_TEMPLATES = {
    "CONTRACT": [
        {"sequence": 1, "step_code": "DEPARTMENT_MANAGER", "manager_level": 1},
        {"sequence": 2, "step_code": "LEGAL_REVIEW", "candidate_role": "OA Legal"},
        {
            "sequence": 3,
            "step_code": "FINANCE_REVIEW",
            "candidate_role": "OA Finance",
            "amount_min": 10000,
        },
        {
            "sequence": 4,
            "step_code": "REQUESTER_CONFIRMATION",
            "candidate_group": "REQUESTER",
        },
    ],
    "EXPENSE": [
        {"sequence": 1, "step_code": "DIRECT_MANAGER", "manager_level": 1},
        {
            "sequence": 2,
            "step_code": "DEPARTMENT_HEAD",
            "manager_level": 2,
            "amount_min": 5000,
        },
        {"sequence": 3, "step_code": "FINANCE_REVIEW", "candidate_role": "OA Finance"},
    ],
    "LEAVE": [
        {"sequence": 1, "step_code": "DIRECT_MANAGER", "manager_level": 1},
        {"sequence": 2, "step_code": "HR_REVIEW", "candidate_role": "OA HR"},
    ],
}


def ensure_default_templates() -> None:
    if not frappe.db.table_exists("OA Approval Template"):
        return
    for workflow_type, steps in DEFAULT_TEMPLATES.items():
        name = f"TPL-{workflow_type}-1"
        if frappe.db.exists("OA Approval Template", name):
            continue
        frappe.get_doc(
            {
                "doctype": "OA Approval Template",
                "workflow_type": workflow_type,
                "template_version": 1,
                "enabled": 1,
                "condition_json": "{}",
                "steps": [
                    {
                        "approval_rule": "ALL",
                        "allow_delegation": 1,
                        "sla_hours": 24,
                        **step,
                    }
                    for step in steps
                ],
            }
        ).insert(ignore_permissions=True)


def ensure_integration_service() -> None:
    api_key = os.environ.get("OA_FRAPPE_API_KEY")
    api_secret = os.environ.get("OA_FRAPPE_API_SECRET")
    if not api_key or not api_secret:
        return
    legacy_email = "oa-integration-service@example.test"
    if frappe.db.exists("User", legacy_email):
        legacy = frappe.get_doc("User", legacy_email)
        if legacy.api_key == api_key:
            legacy.api_key = None
            legacy.api_secret = None
            legacy.save(ignore_permissions=True)
    email = "oa-frappe-service@example.test"
    if frappe.db.exists("User", email):
        user = frappe.get_doc("User", email)
    else:
        user = frappe.get_doc(
            {
                "doctype": "User",
                "email": email,
                "first_name": "OA Frappe Service",
                "enabled": 1,
                "send_welcome_email": 0,
                "user_type": "System User",
                "roles": [{"role": "OA Business Admin"}],
            }
        ).insert(ignore_permissions=True)
    user.api_key = api_key
    user.api_secret = api_secret
    if "OA Business Admin" not in {row.role for row in user.roles}:
        user.append("roles", {"role": "OA Business Admin"})
    user.save(ignore_permissions=True)
    sub = "oa-frappe-service-sub"
    if not frappe.db.exists("OA Employee Profile", sub):
        frappe.get_doc(
            {
                "doctype": "OA Employee Profile",
                "user": email,
                "keycloak_sub": sub,
                "display_name": "OA Frappe Service",
                "department_id": "PLATFORM",
                "department_path": "/org/acme/platform",
                "active": 1,
            }
        ).insert(ignore_permissions=True)


def after_install() -> None:
    ensure_roles()
    ensure_default_templates()
    ensure_integration_service()


def after_migrate() -> None:
    ensure_roles()
    ensure_default_templates()
    ensure_integration_service()
