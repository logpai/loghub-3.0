from __future__ import annotations

from typing import Any

import frappe
from frappe.utils import add_to_date, now_datetime

from oa_hub.api.v1.attachments import _require_service_actor


@frappe.whitelist(methods=["POST"])
def claim_batch(limit: int = 50) -> dict[str, list[dict[str, Any]]]:
    _require_service_actor()
    now = now_datetime()
    stale = frappe.get_all(
        "OA Outbox Event",
        filters={"status": "PUBLISHING", "modified": ["<=", add_to_date(now, minutes=-5)]},
        pluck="name",
        limit=100,
        ignore_permissions=True,
    )
    for name in stale:
        frappe.db.set_value(
            "OA Outbox Event",
            name,
            {"status": "RETRY", "next_attempt_at": now},
            update_modified=False,
        )
    candidates = frappe.get_all(
        "OA Outbox Event",
        filters={
            "status": ["in", ["PENDING", "RETRY"]],
            "next_attempt_at": ["<=", now],
        },
        fields=[
            "name",
            "event_id",
            "event_type",
            "aggregate_type",
            "aggregate_id",
            "aggregate_version",
            "payload_json",
            "trace_id",
            "attempt_count",
        ],
        order_by="creation asc",
        limit=min(max(int(limit), 1), 100),
        ignore_permissions=True,
    )
    claimed: list[dict[str, Any]] = []
    for row in candidates:
        frappe.db.get_value("OA Outbox Event", row.name, "name", for_update=True)
        if frappe.db.get_value("OA Outbox Event", row.name, "status") not in {"PENDING", "RETRY"}:
            continue
        frappe.db.set_value("OA Outbox Event", row.name, "status", "PUBLISHING")
        claimed.append(dict(row))
    return {"items": claimed}


@frappe.whitelist(methods=["POST"])
def complete(event_id: str, success: int, error: str = "") -> dict[str, Any]:
    _require_service_actor()
    frappe.db.get_value("OA Outbox Event", event_id, "name", for_update=True)
    event = frappe.get_doc("OA Outbox Event", event_id)
    if event.status == "PUBLISHED":
        return {"event_id": event_id, "status": "PUBLISHED", "replayed": True}
    if event.status != "PUBLISHING":
        frappe.throw("OA_STATE_CONFLICT: event is not claimed", frappe.ValidationError)
    if int(success):
        event.status = "PUBLISHED"
        event.published_at = now_datetime()
        event.last_error = ""
    else:
        event.attempt_count = int(event.attempt_count) + 1
        event.status = "DEAD" if event.attempt_count >= 10 else "RETRY"
        event.next_attempt_at = add_to_date(
            now_datetime(), seconds=min(2 ** min(event.attempt_count, 8), 300)
        )
        event.last_error = (error or "publish failed")[:500]
    event.save(ignore_permissions=True)
    return {"event_id": event_id, "status": event.status, "attempt_count": event.attempt_count}
