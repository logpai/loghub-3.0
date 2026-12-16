from __future__ import annotations

import uuid

import frappe
from frappe.model.document import Document

from oa_hub.domain.files import UnsafeFileName, normalize_filename


class OAAttachment(Document):
    def before_insert(self) -> None:
        self.attachment_id = self.attachment_id or f"att_{uuid.uuid4().hex}"

    def validate(self) -> None:
        try:
            normalized = normalize_filename(self.filename)
        except UnsafeFileName as exc:
            frappe.throw(str(exc), frappe.ValidationError)
            return
        if normalized != self.filename or not self.path.endswith(f"/{self.filename}"):
            frappe.throw("Attachment path or filename is not canonical", frappe.ValidationError)
        if int(self.size_bytes or 0) < 0:
            frappe.throw("Attachment size cannot be negative", frappe.ValidationError)

    def on_trash(self) -> None:
        frappe.throw("Attachments must be logically deleted", frappe.PermissionError)
