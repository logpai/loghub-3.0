from __future__ import annotations

import asyncio
from contextlib import suppress
import json
import time
from typing import Any, cast

import aio_pika
from aio_pika import DeliveryMode, ExchangeType, Message
from prometheus_client import Counter, Histogram
from opentelemetry.trace import SpanKind

from oa_integration_service.config import Settings
from oa_integration_service.frappe.client import FrappeClient
from oa_integration_service.observability.context import (
    bind_context,
    new_traceparent,
    reset_context,
)
from oa_integration_service.observability.tracing import (
    injected_headers,
    record_exception,
    span_traceparent,
    start_span,
)


PUBLISHED = Counter(
    "oa_outbox_publish_total", "Outbox publisher outcomes", ["result", "event_type"]
)
PUBLISH_LATENCY = Histogram("oa_outbox_publish_duration_seconds", "Confirmed publish latency")


class OutboxPublisher:
    def __init__(self, settings: Settings, frappe: FrappeClient) -> None:
        self.settings = settings
        self.frappe = frappe
        self.connection: aio_pika.abc.AbstractRobustConnection | None = None
        self.exchange: aio_pika.abc.AbstractExchange | None = None
        self.task: asyncio.Task[None] | None = None
        self.stop_event = asyncio.Event()

    @property
    def ready(self) -> bool:
        return bool(self.connection and not self.connection.is_closed and self.exchange)

    async def probe(self) -> bool:
        connection: aio_pika.abc.AbstractConnection | None = None
        try:
            connection = await aio_pika.connect(
                self.settings.RABBITMQ_URL.get_secret_value(),
                timeout=min(self.settings.HTTP_TIMEOUT_SECONDS, 3.0),
            )
            return not connection.is_closed
        except Exception:
            return False
        finally:
            if connection and not connection.is_closed:
                await connection.close()

    async def start(self) -> None:
        self.connection = await aio_pika.connect_robust(
            self.settings.RABBITMQ_URL.get_secret_value(),
            timeout=self.settings.HTTP_TIMEOUT_SECONDS,
        )
        channel = await self.connection.channel(publisher_confirms=True, on_return_raises=True)
        self.exchange = await channel.declare_exchange(
            "oa.domain.v1", ExchangeType.TOPIC, durable=True
        )
        dlx = await channel.declare_exchange("oa.dlx.v1", ExchangeType.TOPIC, durable=True)
        shared_dead = await channel.declare_queue("oa.dead.v1", durable=True)
        await shared_dead.bind(dlx, routing_key="#")
        for queue_name in ("oa.search.indexer.v1", "oa.notifications.v1"):
            queue = await channel.declare_queue(
                queue_name,
                durable=True,
                arguments={"x-dead-letter-exchange": "oa.dlx.v1"},
            )
            await queue.bind(self.exchange, routing_key="#")
        self.task = asyncio.create_task(self.run(), name="oa-outbox-publisher")

    async def stop(self) -> None:
        self.stop_event.set()
        if self.task:
            self.task.cancel()
            with suppress(asyncio.CancelledError):
                await self.task
        if self.connection:
            await self.connection.close()

    async def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                events = await self.frappe.claim_outbox(50)
                if not events:
                    await asyncio.sleep(1)
                    continue
                for event in events:
                    await self.publish(event)
            except asyncio.CancelledError:
                raise
            except Exception:
                await asyncio.sleep(2)

    async def publish(self, event: dict[str, object]) -> None:
        if self.exchange is None:
            raise RuntimeError("RabbitMQ exchange is not initialized")
        event_id = str(event["event_id"])
        event_type = str(event["event_type"])
        started = time.monotonic()
        payload = json.loads(str(event["payload_json"]))
        parent = new_traceparent(str(event["trace_id"]))
        run_id = str(payload.get("run_id") or "") or None
        try:
            with start_span(
                f"{event_type} publish",
                kind=SpanKind.PRODUCER,
                headers={"traceparent": parent},
                attributes={
                    "messaging.system": "rabbitmq",
                    "messaging.destination.name": "oa.domain.v1",
                    "messaging.message.id": event_id,
                    "oa.run_id": run_id or "",
                    "oa.version_profile_id": self.settings.VERSION_PROFILE_ID,
                },
            ):
                active_parent = span_traceparent() or parent
                tokens = bind_context(
                    traceparent=active_parent,
                    event_id=event_id,
                    run_id=run_id,
                    span_id=active_parent.split("-")[2],
                )
                try:
                    await self.exchange.publish(
                        Message(
                            body=json.dumps(payload, separators=(",", ":")).encode(),
                            content_type="application/cloudevents+json",
                            delivery_mode=DeliveryMode.PERSISTENT,
                            message_id=event_id,
                            correlation_id=str(event["trace_id"]),
                            type=event_type,
                            headers=cast(
                                Any,
                                injected_headers(
                                    {
                                        "traceparent": active_parent,
                                        "run_id": run_id or "",
                                        "version_profile_id": self.settings.VERSION_PROFILE_ID,
                                    }
                                ),
                            ),
                        ),
                        routing_key=event_type,
                        mandatory=True,
                        timeout=self.settings.HTTP_TIMEOUT_SECONDS,
                    )
                finally:
                    reset_context(tokens)
            await self.frappe.complete_outbox(event_id, True)
            PUBLISHED.labels(result="confirmed", event_type=event_type).inc()
        except Exception as exc:
            record_exception(exc)
            PUBLISHED.labels(result=type(exc).__name__, event_type=event_type).inc()
            await self.frappe.complete_outbox(event_id, False, type(exc).__name__)
        finally:
            PUBLISH_LATENCY.observe(time.monotonic() - started)
