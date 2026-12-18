from __future__ import annotations

from contextlib import asynccontextmanager
import logging
import time
import uuid
from typing import AsyncIterator

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
import httpx
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from opentelemetry.trace import SpanKind

from oa_integration_service import __version__
from oa_integration_service.api.files import router as files_router
from oa_integration_service.api.agent_tools import router as agent_tools_router
from oa_integration_service.api.search import router as search_router
from oa_integration_service.auth.verifier import OIDCTokenVerifier
from oa_integration_service.config import get_settings
from oa_integration_service.domain.files import FilePolicyError
from oa_integration_service.frappe.client import FrappeClient, FrappeDependencyError
from oa_integration_service.messaging.publisher import OutboxPublisher
from oa_integration_service.nextcloud.client import NextcloudClient, NextcloudDependencyError
from oa_integration_service.notifications.consumer import NotificationConsumer
from oa_integration_service.observability.context import (
    bind_context,
    reset_context,
    trace_id_var,
    traceparent_var,
)
from oa_integration_service.observability.logging import configure_logging
from oa_integration_service.observability.tracing import (
    configure_tracing,
    record_exception,
    span_traceparent,
    start_span,
)
from oa_integration_service.reconciliation.service import Reconciler, ReconciliationScheduler
from oa_integration_service.search.client import SearchClient, SearchDependencyError
from oa_integration_service.search.consumer import SearchConsumer


REQUESTS = Counter("oa_http_requests_total", "HTTP requests", ["route", "method", "status"])
DURATION = Histogram("oa_http_request_duration_seconds", "HTTP request duration", ["route"])


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    configure_logging(
        environment=settings.ENVIRONMENT, version_profile_id=settings.VERSION_PROFILE_ID
    )
    app.state.tracer_provider = configure_tracing(settings)
    client = httpx.AsyncClient(follow_redirects=False)
    app.state.settings = settings
    app.state.http_client = client
    app.state.verifier = OIDCTokenVerifier(settings, client)
    app.state.frappe = FrappeClient(settings, client)
    app.state.nextcloud = NextcloudClient(settings, client)
    app.state.search = SearchClient(settings)
    await app.state.search.ready()
    app.state.publisher = OutboxPublisher(settings, app.state.frappe)
    await app.state.publisher.start()
    app.state.notification_consumer = NotificationConsumer(settings, app.state.frappe)
    await app.state.notification_consumer.start()
    app.state.search_consumer = SearchConsumer(settings, app.state.frappe, app.state.search)
    await app.state.search_consumer.start()
    app.state.reconciler = Reconciler(app.state.frappe, app.state.nextcloud, app.state.search)
    app.state.reconciliation_scheduler = ReconciliationScheduler(
        app.state.reconciler, settings.RECONCILIATION_INTERVAL_SECONDS
    )
    app.state.reconciliation_scheduler.start()
    yield
    await app.state.reconciliation_scheduler.stop()
    await app.state.search_consumer.stop()
    await app.state.notification_consumer.stop()
    await app.state.publisher.stop()
    await app.state.search.close()
    await client.aclose()
    if app.state.tracer_provider:
        app.state.tracer_provider.shutdown()


def create_app() -> FastAPI:
    application = FastAPI(
        title="OA Integration Service",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        lifespan=lifespan,
    )
    application.include_router(files_router)
    application.include_router(agent_tools_router)
    application.include_router(search_router)

    @application.middleware("http")
    async def correlation(request: Request, call_next: object) -> object:
        request_id = request.headers.get("X-Request-ID")
        try:
            request_id = str(uuid.UUID(request_id)) if request_id else str(uuid.uuid4())
        except ValueError:
            request_id = str(uuid.uuid4())
        request.state.request_id = request_id
        route = request.url.path
        with start_span(
            f"{request.method} {route}",
            kind=SpanKind.SERVER,
            headers=request.headers,
            attributes={"http.request.method": request.method, "url.path": route},
        ):
            active_traceparent = span_traceparent() or request.headers.get("traceparent")
            tokens = bind_context(
                request_id=request_id,
                traceparent=active_traceparent,
                run_id=request.headers.get("X-Run-ID"),
                span_id=(active_traceparent or "").split("-")[2] or None,
            )
            request.state.trace_id = trace_id_var.get()
            started = time.monotonic()
            try:
                response = await call_next(request)  # type: ignore[operator]
                duration_ms = (time.monotonic() - started) * 1000
                response.headers["X-Request-ID"] = request_id
                response.headers["traceparent"] = span_traceparent() or traceparent_var.get() or ""
                REQUESTS.labels(
                    route=route, method=request.method, status=response.status_code
                ).inc()
                DURATION.labels(route=route).observe(duration_ms / 1000)
                logging.getLogger(__name__).info(
                    "HTTP request completed",
                    extra={
                        "route": route,
                        "operation": request.method,
                        "result": str(response.status_code),
                        "duration_ms": duration_ms,
                    },
                )
                return response
            except Exception as exc:
                record_exception(exc)
                raise
            finally:
                reset_context(tokens)

    @application.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {
                    "code": str(exc.detail),
                    "message": str(exc.detail).replace("OA_", "").replace("_", " ").title(),
                    "request_id": getattr(request.state, "request_id", ""),
                    "trace_id": getattr(request.state, "trace_id", ""),
                    "details": [],
                }
            },
        )

    @application.exception_handler(FilePolicyError)
    async def validation_error(request: Request, exc: FilePolicyError) -> JSONResponse:
        return await http_error(
            request, HTTPException(status_code=422, detail=str(exc).split(":")[0])
        )

    @application.exception_handler(FrappeDependencyError)
    @application.exception_handler(NextcloudDependencyError)
    @application.exception_handler(SearchDependencyError)
    async def dependency_error(request: Request, exc: Exception) -> JSONResponse:
        return await http_error(
            request, HTTPException(status_code=503, detail="OA_DEPENDENCY_UNAVAILABLE")
        )

    @application.get("/health/live")
    async def live() -> dict[str, str]:
        return {"status": "live", "version": __version__}

    @application.get("/health/ready")
    async def ready(request: Request) -> JSONResponse:
        frappe_ready, nextcloud_ready = (
            await request.app.state.frappe.ready(),
            await request.app.state.nextcloud.ready(),
        )
        rabbitmq_ready = await request.app.state.publisher.probe()
        notifications_ready = bool(request.app.state.notification_consumer.ready)
        opensearch_ready = await request.app.state.search.ready()
        indexer_ready = bool(request.app.state.search_consumer.ready)
        ready_state = (
            frappe_ready
            and nextcloud_ready
            and rabbitmq_ready
            and notifications_ready
            and opensearch_ready
            and indexer_ready
        )
        return JSONResponse(
            status_code=200 if ready_state else 503,
            content={
                "status": "ready" if ready_state else "degraded",
                "dependencies": {
                    "frappe": frappe_ready,
                    "nextcloud": nextcloud_ready,
                    "rabbitmq": rabbitmq_ready,
                    "notifications": notifications_ready,
                    "opensearch": opensearch_ready,
                    "search_indexer": indexer_ready,
                },
            },
        )

    @application.get("/metrics", response_class=PlainTextResponse)
    async def metrics() -> PlainTextResponse:
        return PlainTextResponse(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    return application


app = create_app()
