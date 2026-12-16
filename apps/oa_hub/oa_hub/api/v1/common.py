from __future__ import annotations

import uuid
import os
from typing import Any


def principal() -> Any:
    import frappe

    if frappe.session.user in {"", "Guest"}:
        frappe.throw("OA_AUTH_REQUIRED: authentication is required", frappe.AuthenticationError)
    profile_name = frappe.db.get_value(
        "OA Employee Profile", {"user": frappe.session.user, "active": 1}, "name"
    )
    if not profile_name:
        frappe.throw("OA_AUTH_REQUIRED: active OA identity is required", frappe.AuthenticationError)
    return frappe.get_doc("OA Employee Profile", profile_name)


def trace_id() -> str:
    import frappe

    try:
        value = frappe.get_request_header("X-Request-ID")
    except RuntimeError:
        value = None
    value = value or str(uuid.uuid4())
    try:
        return str(uuid.UUID(value))
    except (TypeError, ValueError) as exc:
        frappe.throw("OA_VALIDATION_FAILED: X-Request-ID must be a UUID", frappe.ValidationError)
        raise exc


def experiment_run_id() -> str | None:
    """Return a trusted run ID from an internal runner or sanitized gateway context."""
    import frappe

    try:
        value = frappe.get_request_header("X-Run-ID")
    except RuntimeError:
        value = None
    value = value or os.environ.get("OA_RUN_ID")
    if not value:
        return None
    try:
        return str(uuid.UUID(value))
    except (TypeError, ValueError) as exc:
        frappe.throw("OA_VALIDATION_FAILED: run_id must be a UUID", frappe.ValidationError)
        raise exc


def idempotency_key(explicit: str | None = None) -> str:
    import frappe

    try:
        header_value = frappe.get_request_header("Idempotency-Key")
    except RuntimeError:
        header_value = None
    value = explicit or header_value
    if not value:
        frappe.throw("OA_VALIDATION_FAILED: Idempotency-Key is required", frappe.ValidationError)
    return str(value)
