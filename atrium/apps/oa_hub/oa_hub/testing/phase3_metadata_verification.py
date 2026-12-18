from __future__ import annotations

import uuid
from typing import Any

import frappe

from oa_hub.api.v1.attachments import register, update_sync
from oa_hub.api.v1.permissions import resolve
from oa_hub.api.v1.requests import create
from oa_hub.identity.jit import IdentityClaims, sync_identity
from oa_hub.testing.phase1_verification import ALICE_SUB, BOB_SUB, PLATFORM_ADMIN_SUB


SERVICE_SUB = "oa-integration-service-sub"


def _service_user() -> str:
    profile = sync_identity(
        IdentityClaims.from_verified_token(
            {
                "sub": SERVICE_SUB,
                "preferred_username": "oa-integration-service",
                "email": "oa-integration-service@example.test",
                "name": "OA Integration Service",
                "groups": ["/org/acme/platform"],
                "department_ids": ["PLATFORM"],
                "realm_access": {"roles": ["oa_business_admin"]},
            }
        )
    )
    return str(frappe.db.get_value("OA Employee Profile", profile, "user"))


def run() -> dict[str, Any]:
    frappe.set_user("Administrator")
    service_user = _service_user()
    alice_user = frappe.db.get_value("OA Employee Profile", ALICE_SUB, "user")
    if not alice_user:
        raise AssertionError("Phase 1 identity fixture is required")
    frappe.set_user(alice_user)
    request = create(
        "contract",
        {
            "contract_title": "Attachment Metadata Verification",
            "contract_type": "Services",
            "counterparty": "English File Supplier LLC",
        },
        idempotency_key_value=str(uuid.uuid4()),
    )

    frappe.set_user(service_user)
    key = str(uuid.uuid4())
    reserved = register(
        request["doctype"],
        request["name"],
        "../Legal\\Terms-v1.docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        128,
        ALICE_SUB,
        idempotency_key_value=key,
    )
    replayed = register(
        request["doctype"],
        request["name"],
        "../Legal\\Terms-v1.docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        128,
        ALICE_SUB,
        idempotency_key_value=key,
    )
    if (
        not replayed["idempotency_replayed"]
        or replayed["attachment_id"] != reserved["attachment_id"]
    ):
        raise AssertionError("attachment reservation idempotency failed")
    first_sync = update_sync(
        reserved["attachment_id"],
        "SYNCED",
        nextcloud_file_id="nc-phase3-file-1",
        etag='"etag-v1"',
        size_bytes=128,
    )
    unchanged = update_sync(
        reserved["attachment_id"],
        "SYNCED",
        nextcloud_file_id="nc-phase3-file-1",
        etag='"etag-v1"',
        size_bytes=128,
    )
    second_sync = update_sync(
        reserved["attachment_id"],
        "SYNCED",
        nextcloud_file_id="nc-phase3-file-1",
        etag='"etag-v2"',
        size_bytes=132,
    )
    if not first_sync["event_id"] or unchanged["event_id"] or not second_sync["event_id"]:
        raise AssertionError("ETag event idempotency failed")

    owner_acl = resolve(request["doctype"], request["name"], ALICE_SUB)
    manager_acl = resolve(request["doctype"], request["name"], BOB_SUB)
    platform_acl = resolve(request["doctype"], request["name"], PLATFORM_ADMIN_SUB)
    if not owner_acl["can_write"] or not manager_acl["can_read"] or platform_acl["can_read"]:
        raise AssertionError("file ACL resolution violated the OA role boundary")
    current_version = frappe.db.get_value(request["doctype"], request["name"], "version")
    if int(current_version) != 3:
        raise AssertionError("only distinct ETag changes should increment the aggregate version")

    frappe.set_user("Administrator")
    frappe.db.commit()
    return {
        "attachment_id": reserved["attachment_id"],
        "canonical_path": reserved["path"],
        "normalized_filename": reserved["filename"],
        "status": second_sync["status"],
        "etag": second_sync["etag"],
        "aggregate_version": current_version,
        "acl": {
            "owner_can_write": owner_acl["can_write"],
            "manager_can_read": manager_acl["can_read"],
            "platform_admin_can_read": platform_acl["can_read"],
        },
    }
