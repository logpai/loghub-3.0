from __future__ import annotations

from contextlib import asynccontextmanager
import hashlib
import hmac
import json
from typing import Annotated, Any, AsyncIterator, cast
import uuid

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse
import httpx
from prometheus_client import CONTENT_TYPE_LATEST, Counter, generate_latest

from agent_control_service import __version__
from agent_control_service.auth import OIDCVerifier
from agent_control_service.config import get_settings
from agent_control_service.events import EventPublisher
from agent_control_service.observability import configure as configure_tracing
from agent_control_service.observability import span as start_span
from agent_control_service.observability import traceparent
from agent_control_service.policy import ToolPolicy, validate_target
from agent_control_service.store import Store


DECISIONS = Counter("oa_agent_tool_decisions_total", "Tool decisions", ["decision", "tool"])


def digest(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode()).hexdigest()


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    app.state.settings = settings
    app.state.policy = ToolPolicy(settings.TOOL_CATALOG_FILE, settings.AGENT_POLICY_FILE)
    app.state.store = Store(settings.DATABASE_PATH)
    app.state.client = httpx.AsyncClient(follow_redirects=False)
    app.state.verifier = OIDCVerifier(
        str(settings.KEYCLOAK_ISSUER),
        settings.JWT_AUDIENCE,
        app.state.client,
        settings.JWKS_CACHE_SECONDS,
    )
    app.state.events = EventPublisher(
        settings.RABBITMQ_URL.get_secret_value(), settings.EVENTS_ENABLED
    )
    await app.state.events.start()
    app.state.tracer_provider = configure_tracing(settings)
    yield
    await app.state.events.stop()
    if app.state.tracer_provider:
        app.state.tracer_provider.shutdown()
    await app.state.client.aclose()


def signed_payload(request: Request, signature: str | None, body: bytes) -> dict[str, Any]:
    expected = hmac.new(
        request.app.state.settings.SERVICE_DELEGATION_SECRET.get_secret_value().encode(),
        body,
        "sha256",
    ).hexdigest()
    if not signature or not hmac.compare_digest(signature, expected):
        raise HTTPException(401, "OA_DELEGATION_INVALID")
    value = json.loads(body)
    if not isinstance(value, dict):
        raise HTTPException(422, "OA_VALIDATION_FAILED")
    return value


async def reviewer(
    request: Request,
    authorization: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "OA_AUTH_REQUIRED")
    try:
        claims = cast(dict[str, Any], await request.app.state.verifier.verify(authorization[7:]))
    except Exception as exc:
        raise HTTPException(401, "OA_TOKEN_INVALID") from exc
    roles = set(claims.get("realm_access", {}).get("roles", []))
    if not roles.intersection({"oa_ai_reviewer", "oa_business_admin"}):
        raise HTTPException(403, "OA_REVIEWER_ROLE_REQUIRED")
    return claims


def create_app() -> FastAPI:
    application = FastAPI(
        title="OA Agent Control Service", version=__version__, docs_url="/docs", lifespan=lifespan
    )

    @application.middleware("http")
    async def correlation(request: Request, call_next: Any) -> Any:
        try:
            request_id = str(uuid.UUID(request.headers.get("X-Request-ID", "")))
        except ValueError:
            request_id = str(uuid.uuid4())
        with start_span(f"{request.method} {request.url.path}", request.headers) as active_span:
            active_span.set_attribute("http.request.method", request.method)
            active_span.set_attribute("url.path", request.url.path)
            active_span.set_attribute("oa.request_id", request_id)
            response = await call_next(request)
            response.headers["X-Request-ID"] = request_id
            response.headers["traceparent"] = traceparent()
            return response

    @application.get("/health/live")
    async def live() -> dict[str, str]:
        return {"status": "live", "version": __version__}

    @application.get("/health/ready")
    async def ready() -> dict[str, str]:
        return {"status": "ready"}

    @application.get("/metrics", response_class=PlainTextResponse)
    async def metrics() -> PlainTextResponse:
        return PlainTextResponse(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    @application.post("/internal/v1/proposals", status_code=201)
    async def create_proposal(
        request: Request,
        signature: Annotated[str | None, Header(alias="X-OA-Delegation-Signature")] = None,
    ) -> dict[str, Any]:
        raw = await request.body()
        body = signed_payload(request, signature, raw)
        actor = body.get("actor", {})
        if not actor.get("sub") or not actor.get("tenant") or not body.get("idempotency_key"):
            raise HTTPException(422, "OA_VALIDATION_FAILED")
        try:
            tool = request.app.state.policy.authorize(
                str(body.get("tool_name")), set(actor.get("roles", []))
            )
        except PermissionError as exc:
            DECISIONS.labels(decision="denied", tool=str(body.get("tool_name"))).inc()
            raise HTTPException(403, str(exc)) from exc
        preview = {
            "tool_name": tool.name,
            "arguments_digest": body["arguments_digest"],
            "mutation": tool.mode == "mutation",
            "notice": "This preview has not changed authoritative OA state.",
        }
        status = "pending_approval" if tool.requires_human_approval else "approved"
        try:
            row = request.app.state.store.create(str(uuid.uuid4()), body, preview, status)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        DECISIONS.labels(decision="proposed", tool=tool.name).inc()
        return {"proposal_id": row["id"], "status": row["status"], "preview": preview}

    async def execute(request: Request, proposal_id: str) -> dict[str, Any]:
        row = request.app.state.store.get(proposal_id)
        if not row:
            raise HTTPException(404, "OA_PROPOSAL_NOT_FOUND")
        if row["status"] != "approved":
            raise HTTPException(409, "OA_PROPOSAL_NOT_APPROVED")
        tool = request.app.state.policy.tools[row["tool_name"]]
        target = validate_target(str(request.app.state.settings.INTEGRATION_URL), tool.endpoint)
        headers = {
            "Idempotency-Key": row["idempotency_key"],
            "X-OA-Service-Secret": (
                request.app.state.settings.SERVICE_DELEGATION_SECRET.get_secret_value()
            ),
        }
        arguments = json.loads(row["arguments_json"])
        arguments["_actor_sub"] = row["actor_sub"]
        arguments["_tenant"] = row["tenant"]
        try:
            response = await request.app.state.client.post(
                target,
                json=arguments,
                headers=headers,
                timeout=tool.timeout_seconds,
            )
            response.raise_for_status()
        except httpx.HTTPError as exc:
            raise HTTPException(503, "OA_TOOL_DEPENDENCY_UNAVAILABLE") from exc
        result_text = response.text
        result_digest = digest(result_text)
        request.app.state.store.complete(proposal_id, result_digest, result_text[:240])
        await request.app.state.events.publish(
            "llm.tool.completed.v1",
            f"tool/{proposal_id}",
            {"tool_call_id": proposal_id, "result_digest": result_digest, "duration_ms": 0},
        )
        DECISIONS.labels(decision="completed", tool=tool.name).inc()
        return {"proposal_id": proposal_id, "status": "completed", "result_digest": result_digest}

    @application.post("/v1/proposals/{proposal_id}/approve")
    async def approve(
        proposal_id: str, request: Request, actor: dict[str, Any] = Depends(reviewer)
    ) -> dict[str, Any]:
        if not request.app.state.store.decision(proposal_id, "approved", str(actor.get("sub", ""))):
            raise HTTPException(409, "OA_PROPOSAL_NOT_PENDING")
        DECISIONS.labels(decision="approved", tool="controlled").inc()
        await request.app.state.events.publish(
            "llm.tool.approved.v1",
            f"tool/{proposal_id}",
            {
                "tool_call_id": proposal_id,
                "decision_actor": str(actor.get("sub", "")),
                "decision_at": Store.now(),
            },
        )
        return await execute(request, proposal_id)

    @application.post("/v1/proposals/{proposal_id}/deny")
    async def deny(
        proposal_id: str, request: Request, actor: dict[str, Any] = Depends(reviewer)
    ) -> dict[str, Any]:
        if not request.app.state.store.decision(proposal_id, "denied", str(actor.get("sub", ""))):
            raise HTTPException(409, "OA_PROPOSAL_NOT_PENDING")
        DECISIONS.labels(decision="denied", tool="controlled").inc()
        await request.app.state.events.publish(
            "llm.tool.denied.v1",
            f"tool/{proposal_id}",
            {
                "tool_call_id": proposal_id,
                "decision_actor": str(actor.get("sub", "")),
                "reason_code": "human_denied",
            },
        )
        return {"proposal_id": proposal_id, "status": "denied", "mutation_performed": False}

    @application.post("/internal/v1/proposals/{proposal_id}/execute")
    async def execute_read_only(
        proposal_id: str,
        request: Request,
        service_secret: Annotated[str | None, Header(alias="X-OA-Service-Secret")] = None,
    ) -> dict[str, Any]:
        expected = request.app.state.settings.SERVICE_DELEGATION_SECRET.get_secret_value()
        if not service_secret or not hmac.compare_digest(service_secret, expected):
            raise HTTPException(401, "OA_SERVICE_AUTH_REQUIRED")
        return await execute(request, proposal_id)

    return application


app = create_app()
