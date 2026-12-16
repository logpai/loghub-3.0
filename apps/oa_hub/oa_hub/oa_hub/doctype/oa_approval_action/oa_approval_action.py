from __future__ import annotations

import uuid

import frappe
from frappe.model.document import Document
from frappe.utils import now_datetime


class OAApprovalAction(Document):
    def before_insert(self) -> None:
        self.action_id = self.action_id or str(uuid.uuid4())
        self.created_at = self.created_at or now_datetime()

    def before_save(self) -> None:
        if not self.is_new():
            frappe.throw("Approval actions are append-only", frappe.ValidationError)

    def on_trash(self) -> None:
        frappe.throw("Approval actions cannot be deleted", frappe.PermissionError)
