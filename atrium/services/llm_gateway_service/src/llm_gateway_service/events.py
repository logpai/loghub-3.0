from __future__ import annotations

from datetime import UTC, datetime
import json
from typing import Any
import uuid

import aio_pika


class EventPublisher:
    def __init__(self, url: str, enabled: bool):
        self.url = url
        self.enabled = enabled
        self.connection: aio_pika.abc.AbstractRobustConnection | None = None
        self.exchange: aio_pika.abc.AbstractExchange | None = None

    async def start(self) -> None:
        if not self.enabled:
            return
        if not self.url:
            raise ValueError("OA_RABBITMQ_URL is required when events are enabled")
        self.connection = await aio_pika.connect_robust(self.url, timeout=10)
        channel = await self.connection.channel(publisher_confirms=True)
        dead_letter = await channel.declare_exchange(
            "oa.dlx.v1", aio_pika.ExchangeType.TOPIC, durable=True
        )
        dead_queue = await channel.declare_queue("oa.llm.audit.dlq.v1", durable=True)
        await dead_queue.bind(dead_letter, "llm.#")
        self.exchange = await channel.declare_exchange(
            "oa.events.v1", aio_pika.ExchangeType.TOPIC, durable=True
        )
        queue = await channel.declare_queue(
            "oa.llm.audit.v1",
            durable=True,
            arguments={"x-dead-letter-exchange": "oa.dlx.v1"},
        )
        await queue.bind(self.exchange, "llm.#")

    async def stop(self) -> None:
        if self.connection:
            await self.connection.close()

    async def publish(self, event_type: str, subject: str, data: dict[str, Any]) -> str:
        event_id = str(uuid.uuid4())
        if not self.enabled:
            return event_id
        if self.exchange is None:
            raise RuntimeError("event publisher is not ready")
        envelope = {
            "specversion": "1.0",
            "id": event_id,
            "type": event_type,
            "source": "llm_gateway_service",
            "time": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "subject": subject,
            "data": data,
        }
        await self.exchange.publish(
            aio_pika.Message(
                body=json.dumps(envelope, sort_keys=True).encode(),
                content_type="application/cloudevents+json",
                delivery_mode=aio_pika.DeliveryMode.PERSISTENT,
                message_id=event_id,
                type=event_type,
            ),
            routing_key=event_type,
            mandatory=True,
        )
        return event_id
