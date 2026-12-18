from __future__ import annotations

from datetime import datetime
import hashlib
import math
import time
from typing import Any
import uuid


def _percentile_95(values: list[float]) -> float:
    if not values:
        raise ValueError("at least one latency value is required")
    ordered = sorted(values)
    return ordered[max(0, math.ceil(len(ordered) * 0.95) - 1)]


def historical_submitted_event_visibility(limit: int = 100) -> dict[str, Any]:
    """Report historical submit-event completion, including dependency outages.

    The search consumer creates the ``search.index`` idempotency record only after
    it has fetched the authoritative Frappe document and indexed it successfully.
    Joining that record to the original Outbox row therefore measures the actual
    committed-submit-to-index-complete path without creating synthetic business
    requests or bypassing the message broker.
    """
    import frappe

    bounded_limit = min(max(int(limit), 1), 1_000)
    rows = frappe.db.sql(
        """
        SELECT
            outbox.event_id,
            outbox.creation AS submitted_at,
            completed.creation AS indexed_at
        FROM `tabOA Outbox Event` AS outbox
        INNER JOIN `tabOA Idempotency Record` AS completed
            ON completed.idempotency_key = outbox.event_id
           AND completed.scope = 'search.index'
           AND completed.actor_sub = 'system'
        WHERE outbox.event_type = 'oa.request.submitted.v1'
        ORDER BY outbox.creation DESC
        LIMIT %s
        """,
        (bounded_limit,),
        as_dict=True,
    )
    latencies: list[float] = []
    for row in rows:
        submitted_at = row.submitted_at
        indexed_at = row.indexed_at
        if not isinstance(submitted_at, datetime) or not isinstance(indexed_at, datetime):
            raise TypeError("event visibility timestamps must be datetimes")
        latency = (indexed_at - submitted_at).total_seconds()
        if latency >= 0:
            latencies.append(latency)
    if not latencies:
        raise RuntimeError("no completed oa.request.submitted.v1 search events were found")
    return {
        "event_type": "oa.request.submitted.v1",
        "pipeline": "Frappe transaction -> Outbox -> RabbitMQ -> SearchConsumer -> OpenSearch",
        "samples": len(latencies),
        "p95_seconds": round(_percentile_95(latencies), 3),
        "max_seconds": round(max(latencies), 3),
        "target_seconds": 10,
        "passed": _percentile_95(latencies) < 10,
    }


def live_submitted_event_visibility(samples: int = 20, timeout_seconds: int = 15) -> dict[str, Any]:
    """Generate real submissions and time the live end-to-end indexing path."""
    import frappe

    from oa_hub.api.v1.requests import create, submit
    from oa_hub.testing.phase1_verification import ALICE_SUB

    bounded_samples = min(max(int(samples), 1), 100)
    bounded_timeout = min(max(int(timeout_seconds), 1), 60)
    alice = frappe.db.get_value("OA Employee Profile", ALICE_SUB, "user")
    if not alice:
        raise RuntimeError("Phase 1 Alice identity is required for the performance verification")

    latencies: list[float] = []
    event_ids: list[str] = []
    for number in range(bounded_samples):
        frappe.set_user(alice)
        created = create(
            "contract",
            {
                "contract_title": f"Live event visibility benchmark {uuid.uuid4().hex[:12]}",
                "contract_type": "Services",
                "counterparty": "English Performance Supplier LLC",
                "amount": 1,
                "summary": f"English submit-to-index latency sample {number + 1}",
            },
            idempotency_key_value=str(uuid.uuid4()),
        )
        started = time.monotonic()
        submitted = submit(
            str(created["doctype"]),
            str(created["name"]),
            int(created["version"]),
            idempotency_key_value=str(uuid.uuid4()),
        )
        event_id = str(submitted["event_id"])
        event_ids.append(event_id)
        frappe.db.commit()

        scope_key = hashlib.sha256(f"search.index\0system\0{event_id}".encode()).hexdigest()
        deadline = started + bounded_timeout
        while time.monotonic() < deadline:
            processed = bool(frappe.db.exists("OA Idempotency Record", scope_key))
            frappe.db.commit()
            if processed:
                latencies.append(time.monotonic() - started)
                break
            time.sleep(0.05)
        else:
            raise RuntimeError(
                f"submit event {event_id} did not become indexed within {bounded_timeout} seconds"
            )

    frappe.set_user("Administrator")
    p95 = _percentile_95(latencies)
    return {
        "event_type": "oa.request.submitted.v1",
        "pipeline": "Frappe transaction -> Outbox -> RabbitMQ -> SearchConsumer -> OpenSearch",
        "samples": len(latencies),
        "p95_seconds": round(p95, 3),
        "max_seconds": round(max(latencies), 3),
        "target_seconds": 10,
        "passed": p95 < 10,
        "event_ids": event_ids,
    }
