import json
import logging

from oa_integration_service.observability.context import (
    bind_context,
    outbound_headers,
    reset_context,
    valid_traceparent,
)
from oa_integration_service.observability.logging import JSONFormatter


def test_trace_context_is_validated_propagated_and_reset() -> None:
    parent = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"
    assert valid_traceparent(parent) == parent
    assert valid_traceparent("00-00000000000000000000000000000000-0123456789abcdef-01") is None
    tokens = bind_context(
        request_id="d739f54c-2d94-4b1a-b3a7-1ca3c2e17c42",
        traceparent=parent,
        run_id="run-phase5",
    )
    try:
        assert outbound_headers() == {
            "X-Request-ID": "d739f54c-2d94-4b1a-b3a7-1ca3c2e17c42",
            "traceparent": parent,
            "X-Run-ID": "run-phase5",
        }
    finally:
        reset_context(tokens)
    assert outbound_headers() == {}


def test_json_log_contains_required_correlation_fields_without_secret_data() -> None:
    tokens = bind_context(request_id="d739f54c-2d94-4b1a-b3a7-1ca3c2e17c42")
    try:
        record = logging.LogRecord("oa", logging.INFO, __file__, 1, "Request complete", (), None)
        payload = json.loads(
            JSONFormatter(environment="test", version_profile_id="vp-test").format(record)
        )
    finally:
        reset_context(tokens)
    assert payload["service"] == "oa_integration_service"
    assert payload["version_profile_id"] == "vp-test"
    assert payload["request_id"] == "d739f54c-2d94-4b1a-b3a7-1ca3c2e17c42"
    assert len(payload["trace_id"]) == 32
    assert {
        "timestamp",
        "severity",
        "service",
        "environment",
        "component_version",
        "request_id",
        "trace_id",
        "span_id",
        "run_id",
        "event_id",
        "actor_sub_hash",
        "route",
        "operation",
        "aggregate_type",
        "aggregate_id",
        "result",
        "error_code",
        "duration_ms",
    } <= payload.keys()
    serialized = json.dumps(payload).lower()
    assert all(
        forbidden not in serialized
        for forbidden in ("password", "authorization", "cookie", "mariadb://", "amqp://")
    )
