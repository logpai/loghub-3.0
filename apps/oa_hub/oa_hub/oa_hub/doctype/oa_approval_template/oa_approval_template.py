from __future__ import annotations

import json

import frappe
from frappe.model.document import Document


class OAApprovalTemplate(Document):
    def validate(self) -> None:
        try:
            value = json.loads(self.condition_json or "{}")
        except json.JSONDecodeError:
            frappe.throw("Conditions must be valid JSON", frappe.ValidationError)
        if not isinstance(value, dict):
            frappe.throw("Conditions must be a JSON object", frappe.ValidationError)
        sequences = [step.sequence for step in self.steps]
        if any(not sequence or sequence < 1 for sequence in sequences):
            frappe.throw("Every approval step requires a positive sequence", frappe.ValidationError)

    def before_save(self) -> None:
        previous = self.get_doc_before_save()
        if not previous:
            return
        used = frappe.db.exists("OA Approval Instance", {"template": self.name})
        historical_fields = ("workflow_type", "template_version", "condition_json", "steps")
        if used and any(self.get(field) != previous.get(field) for field in historical_fields):
            frappe.throw(
                "A used approval template is immutable; create a new template version",
                frappe.ValidationError,
            )
