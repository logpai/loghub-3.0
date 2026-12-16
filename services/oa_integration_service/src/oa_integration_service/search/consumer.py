from __future__ import annotations

import asyncio
import json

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
from oa_integration_service.search.client import SearchClient


CONSUMED = Counter("oa_search_events_total", "Search event consumer outcomes", ["result"])
REQUEST_DOCTYPES = {"OA Contract Request", "OA Expense Request", "OA Leave Request"}


class SearchConsumer:
    def __init__(self, settings: Settings, frappe: FrappeClient, search: SearchClient) -> None:
        self.settings = settings
        self.frappe = frappe
        self.search = search
        self.connection: aio_pika.abc.AbstractRobustConnection | None = None
        self.queue: aio_pika.abc.AbstractQueue | None = None
        self.attempts: dict[str, int] = {}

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
            "oa.search.indexer.v1",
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
            f"{message.type or 'cloud_event'} process",
            kind=SpanKind.CONSUMER,
            headers={**headers, "traceparent": parent},
            attributes={
                "messaging.system": "rabbitmq",
                "messaging.destination.name": "oa.search.indexer.v1",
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
                await self._handle_bound(message, event_id)
            finally:
                reset_context(tokens)

    async def _handle_bound(
        self, message: aio_pika.abc.AbstractIncomingMessage, event_id: str
    ) -> None:
        try:
            if not event_id:
                raise ValueError("event message has no message_id")
            if await self.frappe.search_event_processed(event_id):
                CONSUMED.labels(result="duplicate").inc()
                await message.ack()
                return
            payload = json.loads(message.body)
            subject = str(payload.get("subject", ""))
            doctype, separator, name = subject.partition("/")
            if not separator or doctype not in REQUEST_DOCTYPES or not name:
                await self.frappe.complete_search_event(event_id, 0, "ignored")
                CONSUMED.labels(result="ignored").inc()
                await message.ack()
                return
            document = await self.frappe.search_document(doctype, name)
            result = await self.search.index_document(document)
            await self.frappe.complete_search_event(
                event_id, int(document["aggregate_version"]), result
            )
            self.attempts.pop(event_id, None)
            CONSUMED.labels(result=result).inc()
            await message.ack()
        except asyncio.CancelledError:
            raise
        except (json.JSONDecodeError, ValueError):
            CONSUMED.labels(result="dead_lettered").inc()
            await message.reject(requeue=False)
        except Exception:
            CONSUMED.labels(result="retry").inc()
            attempt = self.attempts.get(event_id, 0) + 1
            self.attempts[event_id] = attempt
            await asyncio.sleep(min(2**attempt, 30))
            await message.nack(requeue=True)
