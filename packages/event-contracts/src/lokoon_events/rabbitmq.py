"""RabbitMQ publisher and consumer helpers for the iam.events exchange."""

from __future__ import annotations

import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import aio_pika
from aio_pika import DeliveryMode, ExchangeType, Message
from aio_pika.abc import (
    AbstractChannel,
    AbstractExchange,
    AbstractIncomingMessage,
    AbstractQueue,
    AbstractRobustConnection,
)

from lokoon_events.dedup import EventDeduplicationStore, InMemoryDeduplicationStore
from lokoon_events.events import BaseEventPayload, EventEnvelope, parse_event

logger = logging.getLogger(__name__)

IAM_EVENTS_EXCHANGE = "iam.events"
IAM_EVENTS_RETRY_EXCHANGE = "iam.events.retry"
IAM_EVENTS_DLX = "iam.events.dlx"

EventHandler = Callable[[EventEnvelope[BaseEventPayload]], Awaitable[None]]


@dataclass(frozen=True)
class RabbitMQConfig:
    """Configuration for RabbitMQ IAM event publishing and consumption."""

    url: str = "amqp://guest:guest@localhost:5672/"
    exchange_name: str = IAM_EVENTS_EXCHANGE
    retry_exchange_name: str = IAM_EVENTS_RETRY_EXCHANGE
    dlx_name: str = IAM_EVENTS_DLX
    queue_name: str = "iam.consumer.default"
    dlq_name: str = "iam.consumer.default.dlq"
    retry_queue_name: str = "iam.consumer.default.retry"
    binding_keys: tuple[str, ...] = ("iam.#",)
    prefetch_count: int = 20
    max_retries: int = 5
    retry_delay_ms: int = 5000
    dedup_ttl_seconds: int = 86400


class EventPublishError(RuntimeError):
    """Raised when a published event is not confirmed by RabbitMQ."""


@dataclass
class RabbitMQPublisher:
    """Async publisher using a durable topic exchange and publisher confirms."""

    config: RabbitMQConfig
    _connection: AbstractRobustConnection | None = field(default=None, init=False, repr=False)
    _channel: AbstractChannel | None = field(default=None, init=False, repr=False)
    _exchange: AbstractExchange | None = field(default=None, init=False, repr=False)

    async def connect(self) -> None:
        if self._connection is not None and not self._connection.is_closed:
            return
        self._connection = await aio_pika.connect_robust(self.config.url)
        await self.attach_channel(await self._connection.channel(publisher_confirms=True))

    async def attach_channel(self, channel: AbstractChannel) -> None:
        """Attach an existing aio-pika channel (useful for testing or shared connections)."""
        self._channel = channel
        self._exchange = await channel.declare_exchange(
            self.config.exchange_name,
            ExchangeType.TOPIC,
            durable=True,
        )

    async def publish(self, event: EventEnvelope[Any]) -> None:
        if self._exchange is None:
            await self.connect()
        assert self._exchange is not None

        message = Message(
            body=event.to_json_bytes(),
            content_type="application/json",
            delivery_mode=DeliveryMode.PERSISTENT,
            message_id=str(event.event_id),
            correlation_id=event.correlation_id,
            type=event.event_type.value,
            app_id=event.producer,
            headers={
                "schema_version": event.schema_version,
                "aggregate_id": event.aggregate_id,
                "aggregate_version": event.aggregate_version,
                "causation_id": event.causation_id or "",
            },
        )
        confirmation = await self._exchange.publish(
            message,
            routing_key=event.routing_key(),
            mandatory=False,
        )
        if confirmation is not None and getattr(confirmation, "delivery_tag", None) is None:
            raise EventPublishError(f"Broker did not confirm event {event.event_id}")

    async def close(self) -> None:
        if self._channel is not None and not self._channel.is_closed:
            await self._channel.close()
        if self._connection is not None and not self._connection.is_closed:
            await self._connection.close()
        self._exchange = None
        self._channel = None
        self._connection = None


class RabbitMQConsumer:
    """Async consumer with durable retry/DLQ topology and idempotent deduplication."""

    def __init__(
        self,
        config: RabbitMQConfig,
        handler: EventHandler,
        dedup_store: EventDeduplicationStore | None = None,
    ) -> None:
        self.config = config
        self.handler = handler
        self.dedup_store: EventDeduplicationStore = dedup_store or InMemoryDeduplicationStore()
        self._connection: AbstractRobustConnection | None = None
        self._channel: AbstractChannel | None = None
        self._queue: AbstractQueue | None = None
        self._retry_exchange: AbstractExchange | None = None
        self._dlx_exchange: AbstractExchange | None = None
        self._consumer_tag: str | None = None

    async def setup_topology(self, channel: AbstractChannel) -> AbstractQueue:
        self._channel = channel
        await channel.set_qos(prefetch_count=self.config.prefetch_count)

        main_exchange = await channel.declare_exchange(
            self.config.exchange_name, ExchangeType.TOPIC, durable=True
        )
        self._retry_exchange = await channel.declare_exchange(
            self.config.retry_exchange_name, ExchangeType.DIRECT, durable=True
        )
        self._dlx_exchange = await channel.declare_exchange(
            self.config.dlx_name, ExchangeType.DIRECT, durable=True
        )

        dlq = await channel.declare_queue(self.config.dlq_name, durable=True)
        await dlq.bind(self._dlx_exchange, routing_key=self.config.queue_name)

        retry_queue = await channel.declare_queue(
            self.config.retry_queue_name,
            durable=True,
            arguments={
                "x-message-ttl": self.config.retry_delay_ms,
                "x-dead-letter-exchange": "",
                "x-dead-letter-routing-key": self.config.queue_name,
            },
        )
        await retry_queue.bind(self._retry_exchange, routing_key=self.config.queue_name)

        queue = await channel.declare_queue(
            self.config.queue_name,
            durable=True,
            arguments={
                "x-dead-letter-exchange": self.config.dlx_name,
                "x-dead-letter-routing-key": self.config.queue_name,
            },
        )
        for key in self.config.binding_keys:
            await queue.bind(main_exchange, routing_key=key)

        self._queue = queue
        return queue

    async def start(self) -> None:
        self._connection = await aio_pika.connect_robust(self.config.url)
        channel = await self._connection.channel()
        queue = await self.setup_topology(channel)
        self._consumer_tag = await queue.consume(self.process_message)

    async def process_message(self, message: AbstractIncomingMessage) -> None:
        """Process a single incoming AMQP message with dedup, retry, and DLQ routing."""
        try:
            event = parse_event(message.body)
        except Exception as exc:
            logger.exception("Malformed IAM event payload routed directly to DLQ: %s", exc)
            await self._send_to_dlq(message, reason="validation_error")
            await message.ack()
            return

        if await self.dedup_store.is_processed(event.event_id):
            logger.debug("Skipping duplicate IAM event %s", event.event_id)
            await message.ack()
            return

        try:
            await self.handler(event)
        except Exception as exc:
            headers = dict(message.headers or {})
            retry_count = int(headers.get("x-retry-count", 0))
            if retry_count < self.config.max_retries:
                next_retry = retry_count + 1
                logger.warning(
                    "Handler failed for event %s (%s); scheduling retry %d/%d",
                    event.event_id,
                    exc,
                    next_retry,
                    self.config.max_retries,
                )
                await self._send_to_retry(message, next_retry)
            else:
                logger.error(
                    "Handler exhausted %d retries for event %s (%s); routing to DLQ",
                    self.config.max_retries,
                    event.event_id,
                    exc,
                )
                await self._send_to_dlq(message, reason="max_retries_exceeded")
            await message.ack()
            return

        await self.dedup_store.mark_processed(event.event_id, ttl_seconds=self.config.dedup_ttl_seconds)
        await message.ack()

    async def _send_to_retry(self, message: AbstractIncomingMessage, retry_count: int) -> None:
        if self._retry_exchange is None:
            raise RuntimeError("Retry exchange is not initialized")
        headers = dict(message.headers or {})
        headers["x-retry-count"] = retry_count
        retry_msg = Message(
            body=message.body,
            content_type=message.content_type or "application/json",
            delivery_mode=DeliveryMode.PERSISTENT,
            message_id=message.message_id,
            correlation_id=message.correlation_id,
            type=message.type,
            headers=headers,
        )
        await self._retry_exchange.publish(retry_msg, routing_key=self.config.queue_name)

    async def _send_to_dlq(self, message: AbstractIncomingMessage, reason: str) -> None:
        if self._dlx_exchange is None:
            raise RuntimeError("DLX exchange is not initialized")
        headers = dict(message.headers or {})
        headers["x-dlq-reason"] = reason
        dlq_msg = Message(
            body=message.body,
            content_type=message.content_type or "application/json",
            delivery_mode=DeliveryMode.PERSISTENT,
            message_id=message.message_id,
            correlation_id=message.correlation_id,
            type=message.type,
            headers=headers,
        )
        await self._dlx_exchange.publish(dlq_msg, routing_key=self.config.queue_name)

    async def close(self) -> None:
        if self._queue is not None and self._consumer_tag is not None:
            await self._queue.cancel(self._consumer_tag)
        if self._channel is not None and not self._channel.is_closed:
            await self._channel.close()
        if self._connection is not None and not self._connection.is_closed:
            await self._connection.close()


async def follow_revocations(
    url: str,
    apply: Callable[[dict[str, Any]], object],
    *,
    exchange_name: str = IAM_EVENTS_EXCHANGE,
    event_types: tuple[str, ...] = ("iam.session.revoked", "iam.user.suspended", "iam.user.deleted"),
) -> AbstractRobustConnection:
    """Deliver revocation events to *this* replica (e.g. ``RevokedTokenBloomFilter.apply_event``).

    Service queues are shared, so each event reaches one replica; token revocation must reach
    all of them. This binds a server-named, exclusive, auto-delete queue per process. Events sent
    while a replica is down are missed, which is fine: its in-memory filter restarted empty anyway,
    and access tokens are short-lived. Close the returned connection on shutdown.
    """
    connection = await aio_pika.connect_robust(url)
    channel = await connection.channel()
    exchange = await channel.declare_exchange(exchange_name, ExchangeType.TOPIC, durable=True)
    queue = await channel.declare_queue("", exclusive=True, auto_delete=True)
    for key in event_types:
        await queue.bind(exchange, routing_key=key)

    async def on_message(message: AbstractIncomingMessage) -> None:
        async with message.process():
            try:
                envelope = json.loads(message.body)
                if isinstance(envelope, dict):
                    apply(envelope)
            except Exception:  # a bad message must not stop revocations
                logger.exception("Ignoring malformed revocation event")

    await queue.consume(on_message)
    return connection
