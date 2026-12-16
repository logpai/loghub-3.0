from __future__ import annotations

import uuid
from typing import Any

import importlib

frappe: Any = importlib.import_module("frappe")
Document: Any = importlib.import_module("frappe.model.document").Document


class OARequestDocument(Document):  # type: ignore[misc]
    request_id: str | None
    business_status: str
    version: int
    is_deleted: int
    flags: Any

    def before_insert(self) -> None:
        self.request_id = self.request_id or str(uuid.uuid4())
        self.business_status = "DRAFT"
        self.version = 1
        self.is_deleted = 0

    def validate(self) -> None:
        previous = self.get_doc_before_save()
        if (
            previous
            and previous.business_status != self.business_status
            and not self.flags.get("oa_domain_transition")
        ):
            frappe.throw(
                "Status may be changed only through an OA domain action",
                frappe.ValidationError,
            )
        if previous and self.version < previous.version:
            frappe.throw("Version cannot decrease", frappe.ValidationError)
        if (
            previous
            and previous.business_status == self.business_status
            and self.business_status in {"DRAFT", "CHANGES_REQUESTED"}
            and not self.flags.get("oa_domain_transition")
            and int(self.version) == int(previous.version)
        ):
            self.version = int(previous.version) + 1
