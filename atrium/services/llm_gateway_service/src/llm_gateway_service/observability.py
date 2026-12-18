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
from opentelemetry.trace import SpanKind

from llm_gateway_service import __version__
from llm_gateway_service.config import Settings


def configure(settings: Settings) -> TracerProvider | None:
    if not settings.OTEL_ENABLED:
        return None
    provider = TracerProvider(
        resource=Resource.create(
            {
                "service.name": "llm_gateway_service",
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


def span(name: str, headers: Mapping[str, Any]) -> Any:
    carrier = {str(key): str(value) for key, value in headers.items()}
    parent: context.Context = propagate.extract(carrier)
    return trace.get_tracer("llm_gateway_service").start_as_current_span(
        name, context=parent, kind=SpanKind.SERVER
    )


def traceparent() -> str:
    value = trace.get_current_span().get_span_context()
    if not value.is_valid:
        return ""
    return f"00-{value.trace_id:032x}-{value.span_id:016x}-{int(value.trace_flags):02x}"
