from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import uuid
from typing import Any, Callable

from oa_hub.domain.state_machine import DomainConflict


@dataclass(frozen=True, slots=True)
class StoredResponse:
    status: int
    body: dict[str, Any]
    replayed: bool


def canonical_request_hash(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()
    return hashlib.sha256(encoded).hexdigest()


def execute_once(
    *,
    scope: str,
    key: str,
    actor_sub: str,
    payload: dict[str, Any],
    operation: Callable[[], dict[str, Any]],
) -> StoredResponse:
    import frappe
    from frappe.utils import add_to_date, now_datetime

    try:
        uuid.UUID(key)
    except (TypeError, ValueError) as exc:
        raise DomainConflict("OA_VALIDATION_FAILED: Idempotency-Key must be a UUID") from exc
    request_hash = canonical_request_hash(payload)
    scope_key = hashlib.sha256(f"{scope}\0{actor_sub}\0{key}".encode()).hexdigest()
    existing = frappe.db.get_value(
        "OA Idempotency Record",
        scope_key,
        ["request_hash", "response_status", "response_body"],
        as_dict=True,
    )
    if existing:
        if existing.request_hash != request_hash:
            raise DomainConflict("OA_IDEMPOTENCY_CONFLICT: key was used with a different request")
        return StoredResponse(
            status=int(existing.response_status),
            body=json.loads(existing.response_body),
            replayed=True,
        )

    body = operation()
    frappe.get_doc(
        {
            "doctype": "OA Idempotency Record",
            "scope_key": scope_key,
            "scope": scope,
            "idempotency_key": key,
            "actor_sub": actor_sub,
            "request_hash": request_hash,
            "response_status": 200,
            "response_body": json.dumps(body, sort_keys=True, default=str),
            "expires_at": add_to_date(now_datetime(), days=1),
        }
    ).insert(ignore_permissions=True)
    return StoredResponse(status=200, body=body, replayed=False)
