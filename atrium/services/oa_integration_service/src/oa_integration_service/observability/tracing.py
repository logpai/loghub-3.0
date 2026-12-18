from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from opentelemetry import context, propagate, trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.sdk.trace.sampling import ParentBased, TraceIdRatioBased
from opentelemetry.trace import SpanKind, Status, StatusCode

from oa_integration_service import __version__
from oa_integration_service.config import Settings


def configure_tracing(settings: Settings) -> TracerProvider | None:
    if not settings.OTEL_ENABLED:
        return None
    provider = TracerProvider(
        resource=Resource.create(
            {
                "service.name": "oa_integration_service",
                "service.version": __version__,
                "deployment.environment.name": settings.ENVIRONMENT,
                "oa.version_profile_id": settings.VERSION_PROFILE_ID,
            }
        ),
        sampler=ParentBased(TraceIdRatioBased(settings.OTEL_SAMPLE_RATIO)),
    )
    provider.add_span_processor(
        BatchSpanProcessor(
            OTLPSpanExporter(
                endpoint=str(settings.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT),
                timeout=settings.HTTP_TIMEOUT_SECONDS,
            )
        )
    )
    trace.set_tracer_provider(provider)
    HTTPXClientInstrumentor().instrument()
    return provider


def extracted_context(headers: Mapping[str, Any]) -> context.Context:
    carrier = {
        str(key): (value.decode() if isinstance(value, bytes) else str(value))
        for key, value in headers.items()
        if value is not None
    }
    return propagate.extract(carrier)


def injected_headers(values: Mapping[str, str] | None = None) -> dict[str, str]:
    headers = dict(values or {})
    propagate.inject(headers)
    return headers


def span_traceparent() -> str | None:
    span_context = trace.get_current_span().get_span_context()
    if not span_context.is_valid:
        return None
    flags = int(span_context.trace_flags)
    return f"00-{span_context.trace_id:032x}-{span_context.span_id:016x}-{flags:02x}"


def start_span(
    name: str,
    *,
    kind: SpanKind,
    headers: Mapping[str, Any] | None = None,
    attributes: Mapping[str, str | int | float | bool] | None = None,
) -> Any:
    parent = extracted_context(headers or {}) if headers is not None else None
    return trace.get_tracer("oa_integration_service").start_as_current_span(
        name,
        context=parent,
        kind=kind,
        attributes=dict(attributes or {}),
    )


def record_exception(exc: Exception) -> None:
    span = trace.get_current_span()
    span.record_exception(exc)
    span.set_status(Status(StatusCode.ERROR, type(exc).__name__))
