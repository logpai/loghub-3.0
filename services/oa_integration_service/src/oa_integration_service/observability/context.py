from __future__ import annotations

from contextvars import ContextVar, Token
from dataclasses import dataclass
import re
import secrets
import uuid


TRACEPARENT = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
request_id_var: ContextVar[str | None] = ContextVar("request_id", default=None)
trace_id_var: ContextVar[str | None] = ContextVar("trace_id", default=None)
traceparent_var: ContextVar[str | None] = ContextVar("traceparent", default=None)
event_id_var: ContextVar[str | None] = ContextVar("event_id", default=None)
run_id_var: ContextVar[str | None] = ContextVar("run_id", default=None)
span_id_var: ContextVar[str | None] = ContextVar("span_id", default=None)


@dataclass(frozen=True, slots=True)
class ContextTokens:
    request_id: Token[str | None]
    trace_id: Token[str | None]
    traceparent: Token[str | None]
    event_id: Token[str | None]
    run_id: Token[str | None]
    span_id: Token[str | None]


def new_traceparent(trace_id: str | None = None) -> str:
    normalized = (trace_id or secrets.token_hex(16)).replace("-", "").lower()
    if len(normalized) != 32 or not all(
        character in "0123456789abcdef" for character in normalized
    ):
        normalized = secrets.token_hex(16)
    return f"00-{normalized}-{secrets.token_hex(8)}-01"


def valid_traceparent(value: str | None) -> str | None:
    if not value:
        return None
    match = TRACEPARENT.fullmatch(value.strip().lower())
    if not match or match.group(1) == "0" * 32 or match.group(2) == "0" * 16:
        return None
    return value.strip().lower()


def bind_context(
    *,
    request_id: str | None = None,
    traceparent: str | None = None,
    event_id: str | None = None,
    run_id: str | None = None,
    span_id: str | None = None,
) -> ContextTokens:
    request = request_id or str(uuid.uuid4())
    parent = valid_traceparent(traceparent) or new_traceparent(request)
    trace_id = parent.split("-", 3)[1]
    return ContextTokens(
        request_id=request_id_var.set(request),
        trace_id=trace_id_var.set(trace_id),
        traceparent=traceparent_var.set(parent),
        event_id=event_id_var.set(event_id),
        run_id=run_id_var.set(run_id),
        span_id=span_id_var.set(span_id or parent.split("-", 3)[2]),
    )


def reset_context(tokens: ContextTokens) -> None:
    request_id_var.reset(tokens.request_id)
    trace_id_var.reset(tokens.trace_id)
    traceparent_var.reset(tokens.traceparent)
    event_id_var.reset(tokens.event_id)
    run_id_var.reset(tokens.run_id)
    span_id_var.reset(tokens.span_id)


def outbound_headers() -> dict[str, str]:
    headers: dict[str, str] = {}
    if request_id := request_id_var.get():
        headers["X-Request-ID"] = request_id
    if traceparent := traceparent_var.get():
        headers["traceparent"] = traceparent
    if run_id := run_id_var.get():
        headers["X-Run-ID"] = run_id
    from oa_integration_service.observability.tracing import injected_headers

    return injected_headers(headers)
