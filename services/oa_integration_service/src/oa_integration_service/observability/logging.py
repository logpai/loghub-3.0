from __future__ import annotations

from datetime import UTC, datetime
import json
import logging

from oa_integration_service.observability.context import (
    event_id_var,
    request_id_var,
    run_id_var,
    span_id_var,
    trace_id_var,
)


class JSONFormatter(logging.Formatter):
    def __init__(self, *, environment: str, version_profile_id: str) -> None:
        super().__init__()
        self.environment = environment
        self.version_profile_id = version_profile_id

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "severity": record.levelname,
            "service": "oa_integration_service",
            "environment": self.environment,
            "component_version": "0.1.0",
            "message": record.getMessage(),
            "request_id": request_id_var.get(),
            "trace_id": trace_id_var.get(),
            "span_id": span_id_var.get(),
            "event_id": event_id_var.get(),
            "run_id": run_id_var.get(),
            "version_profile_id": self.version_profile_id,
            "actor_sub_hash": getattr(record, "actor_sub_hash", None),
            "route": getattr(record, "route", None),
            "operation": getattr(record, "operation", None),
            "aggregate_type": getattr(record, "aggregate_type", None),
            "aggregate_id": getattr(record, "aggregate_id", None),
            "result": getattr(record, "result", None),
            "error_code": getattr(record, "error_code", None),
            "duration_ms": getattr(record, "duration_ms", None),
            "error_class": (
                record.exc_info[0].__name__
                if record.exc_info and record.exc_info[0] is not None
                else None
            ),
        }
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=True)


def configure_logging(*, environment: str, version_profile_id: str) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(
        JSONFormatter(environment=environment, version_profile_id=version_profile_id)
    )
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("aio_pika").setLevel(logging.WARNING)
    logging.getLogger("aiormq").setLevel(logging.WARNING)
