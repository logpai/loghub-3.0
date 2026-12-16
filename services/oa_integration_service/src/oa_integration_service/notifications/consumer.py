from __future__ import annotations

import aio_pika
from prometheus_client import Counter
from opentelemetry.trace import SpanKind

from oa_integration_service.config import Settings
from oa_integration_service.frappe.client import FrappeClient
from oa_integration_service.observability.context import (
    bind_context,
    new_traceparent,
    reset_context,
)
from oa_integration_service.observability.tracing import span_traceparent, start_span


DELIVERED = Counter("oa_notification_events_total", "Notification consumer outcomes", ["result"])


class NotificationConsumer:
    def __init__(self, settings: Settings, frappe: FrappeClient) -> None:
        self.settings = settings
        self.frappe = frappe
        self.connection: aio_pika.abc.AbstractRobustConnection | None = None
        self.queue: aio_pika.abc.AbstractQueue | None = None

    @property
    def ready(self) -> bool:
        return bool(self.connection and not self.connection.is_closed and self.queue)

    async def start(self) -> None:
        self.connection = await aio_pika.connect_robust(
            self.settings.RABBITMQ_URL.get_secret_value(),
            timeout=self.settings.HTTP_TIMEOUT_SECONDS,
        )
        channel = await self.connection.channel()
        await channel.set_qos(prefetch_count=10)
        self.queue = await channel.declare_queue(
            "oa.notifications.v1",
            durable=True,
            arguments={"x-dead-letter-exchange": "oa.dlx.v1"},
        )
        await self.queue.consume(self.handle)

    async def stop(self) -> None:
        if self.connection:
            await self.connection.close()

    async def handle(self, message: aio_pika.abc.AbstractIncomingMessage) -> None:
        event_id = message.message_id or ""
        headers = dict(message.headers or {})
        parent = str(headers.get("traceparent") or new_traceparent(message.correlation_id))
        run_id = str(headers.get("run_id") or "")
        with start_span(
            f"{message.type or 'cloud_event'} notify",
            kind=SpanKind.CONSUMER,
            headers={**headers, "traceparent": parent},
            attributes={
                "messaging.system": "rabbitmq",
                "messaging.destination.name": "oa.notifications.v1",
                "messaging.message.id": event_id,
                "oa.run_id": run_id,
                "oa.version_profile_id": self.settings.VERSION_PROFILE_ID,
            },
        ):
            active_parent = span_traceparent() or parent
            tokens = bind_context(
                traceparent=active_parent,
                event_id=event_id or None,
                run_id=run_id or None,
                span_id=active_parent.split("-")[2],
            )
            try:
                async with message.process(requeue=False):
                    if not event_id:
                        raise ValueError("event message has no message_id")
                    result = await self.frappe.deliver_notification(event_id, message.body.decode())
                    DELIVERED.labels(
                        result=("duplicate" if result.get("idempotency_replayed") else "delivered")
                    ).inc()
            except Exception:
                DELIVERED.labels(result="dead_lettered").inc()
            finally:
                reset_context(tokens)
