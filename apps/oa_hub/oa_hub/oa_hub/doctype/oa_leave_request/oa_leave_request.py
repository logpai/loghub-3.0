import frappe
from frappe.utils import date_diff

from oa_hub.domain.request_document import OARequestDocument


class OALeaveRequest(OARequestDocument):
    def validate(self) -> None:
        super().validate()
        if self.start_date and self.end_date and self.end_date < self.start_date:
            frappe.throw("End Date must not be before Start Date", frappe.ValidationError)
        if self.start_date and self.end_date:
            self.number_of_days = date_diff(self.end_date, self.start_date) + 1
            overlap = frappe.db.exists(
                "OA Leave Request",
                {
                    "name": ["!=", self.name or ""],
                    "requester_sub": self.requester_sub,
                    "is_deleted": 0,
                    "business_status": ["not in", ["REJECTED", "WITHDRAWN", "CANCELLED"]],
                    "start_date": ["<=", self.end_date],
                    "end_date": [">=", self.start_date],
                },
            )
            if overlap:
                frappe.throw("The leave dates overlap an existing request", frappe.ValidationError)
