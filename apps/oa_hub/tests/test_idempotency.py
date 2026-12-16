from oa_hub.domain.idempotency import canonical_request_hash


def test_request_hash_is_canonical_for_object_key_order() -> None:
    first = canonical_request_hash({"action": "APPROVE", "version": 3})
    second = canonical_request_hash({"version": 3, "action": "APPROVE"})
    assert first == second


def test_request_hash_changes_when_semantics_change() -> None:
    approved = canonical_request_hash({"action": "APPROVE", "version": 3})
    rejected = canonical_request_hash({"action": "REJECT", "version": 3})
    assert approved != rejected
