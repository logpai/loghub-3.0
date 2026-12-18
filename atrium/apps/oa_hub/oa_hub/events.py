from __future__ import annotations

from datetime import UTC, datetime
import json
import uuid
from typing import Any


def add_outbox_event(
    *, event_type: str, aggregate: Any, trace_id: str, data: dict[str, Any]
) -> str:
    """Insert a CloudEvent envelope in the caller's business transaction."""
    import frappe

    event_id = str(uuid.uuid4())
    created_at = datetime.now(UTC)
    payload = {
        "specversion": "1.0",
        "id": event_id,
        "type": event_type,
        "source": "oa_hub",
        "subject": f"{aggregate.doctype}/{aggregate.name}",
        "time": created_at.isoformat().replace("+00:00", "Z"),
        "trace_id": trace_id,
        "run_id": aggregate.run_id or None,
        "data": data,
    }
    frappe.get_doc(
        {
            "doctype": "OA Outbox Event",
            "event_id": event_id,
            "event_type": event_type,
            "aggregate_type": aggregate.doctype,
            "aggregate_id": aggregate.name,
            "aggregate_version": aggregate.version,
            "payload_json": json.dumps(payload, sort_keys=True),
            "trace_id": trace_id,
            "status": "PENDING",
            "attempt_count": 0,
            "next_attempt_at": created_at.replace(tzinfo=None),
        }
    ).insert(ignore_permissions=True)
    return event_id
