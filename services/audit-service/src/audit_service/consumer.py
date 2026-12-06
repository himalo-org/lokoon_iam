"""RabbitMQ consumer for recording IAM domain events into immutable audit logs."""

from __future__ import annotations

import logging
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
from lokoon_events.events import BaseEventPayload, EventEnvelope, IamEventType, parse_event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from audit_service.config import Settings
from audit_service.models import ProcessedEvent
from audit_service.repository import append_audit_event
from audit_service.schemas import AuditEventIngestRequest
from audit_service.scrubber import scrub_metadata

logger = logging.getLogger(__name__)


def envelope_to_audit_request(envelope: EventEnvelope[BaseEventPayload]) -> AuditEventIngestRequest:
    """Map a versioned IAM EventEnvelope into an AuditEventIngestRequest."""
    payload_dict: dict[str, Any] = (
        envelope.payload.model_dump(mode="json")
        if hasattr(envelope.payload, "model_dump")
        else dict(envelope.payload)
    )
    event_type = envelope.event_type
    parts = event_type.value.split(".")
    resource = parts[1] if len(parts) >= 2 else "iam"

    actor_id = (
        payload_dict.get("actor_id")
        or payload_dict.get("suspended_by")
        or payload_dict.get("reactivated_by")
        or payload_dict.get("requested_by")
        or payload_dict.get("merged_by")
        or payload_dict.get("updated_by")
        or payload_dict.get("revoked_by")
        or payload_dict.get("user_id")
    )
    target_id = (
        payload_dict.get("subject_id")
        or payload_dict.get("user_id")
        or payload_dict.get("surviving_user_id")
        or payload_dict.get("role_id")
        or payload_dict.get("organization_id")
        or payload_dict.get("application_id")
        or payload_dict.get("service_account_id")
        or envelope.aggregate_id
    )
    organization_id = payload_dict.get("organization_id")
    application = payload_dict.get("client_id") or envelope.producer
    reason = payload_dict.get("reason") or payload_dict.get("reason_code")

    actor_type = "service"
    if event_type in {IamEventType.SECURITY_ALERT}:
        actor_type = "system"
    elif actor_id and actor_id == target_id:
        actor_type = "user"
    elif actor_id:
        actor_type = "admin"

    result = "success"
    if event_type == IamEventType.SECURITY_ALERT:
        result = "denied"

    metadata = scrub_metadata(
        {
            "event_type": event_type.value,
            "schema_version": envelope.schema_version,
            "aggregate_id": envelope.aggregate_id,
            "aggregate_version": envelope.aggregate_version,
            "causation_id": envelope.causation_id,
            "producer": envelope.producer,
            **payload_dict,
        }
    )

    return AuditEventIngestRequest(
        event_id=str(envelope.event_id),
        actor_id=str(actor_id) if actor_id else None,
        actor_type=actor_type,
        target_id=str(target_id) if target_id else None,
        application=str(application) if application else None,
        organization_id=str(organization_id) if organization_id else None,
        resource=resource,
        action=event_type.value,
        result=result,
        reason=str(reason) if reason else None,
        correlation_id=envelope.correlation_id,
        source_ip=payload_dict.get("source_ip"),
        user_agent=payload_dict.get("user_agent"),
        metadata=metadata,
        created_at=envelope.timestamp,
    )


class AuditEventConsumer:
    """RabbitMQ consumer for `audit.iam.events` with idempotent inbox, retry, and DLQ."""

    def __init__(
        self,
        settings: Settings,
        session_factory: async_sessionmaker[AsyncSession],
    ) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self._connection: AbstractRobustConnection | None = None
        self._channel: AbstractChannel | None = None
        self._queue: AbstractQueue | None = None
        self._retry_exchange: AbstractExchange | None = None
        self._dlx_exchange: AbstractExchange | None = None
        self._consumer_tag: str | None = None

    @property
    def is_connected(self) -> bool:
        return self._connection is not None and not self._connection.is_closed

    async def setup_topology(self, channel: AbstractChannel) -> AbstractQueue:
        self._channel = channel
        await channel.set_qos(prefetch_count=self.settings.rabbitmq_prefetch_count)

        main_exchange = await channel.declare_exchange(
            self.settings.rabbitmq_exchange, ExchangeType.TOPIC, durable=True
        )
        self._retry_exchange = await channel.declare_exchange(
            self.settings.rabbitmq_retry_exchange, ExchangeType.DIRECT, durable=True
        )
        self._dlx_exchange = await channel.declare_exchange(
            self.settings.rabbitmq_dlx, ExchangeType.DIRECT, durable=True
        )

        dlq = await channel.declare_queue(self.settings.rabbitmq_dlq, durable=True)
        await dlq.bind(self._dlx_exchange, routing_key=self.settings.rabbitmq_queue)

        retry_queue = await channel.declare_queue(
            self.settings.rabbitmq_retry_queue,
            durable=True,
            arguments={
                "x-message-ttl": self.settings.rabbitmq_retry_delay_ms,
                "x-dead-letter-exchange": "",
                "x-dead-letter-routing-key": self.settings.rabbitmq_queue,
            },
        )
        await retry_queue.bind(self._retry_exchange, routing_key=self.settings.rabbitmq_queue)

        queue = await channel.declare_queue(
            self.settings.rabbitmq_queue,
            durable=True,
            arguments={
                "x-dead-letter-exchange": self.settings.rabbitmq_dlx,
                "x-dead-letter-routing-key": self.settings.rabbitmq_queue,
            },
        )
        await queue.bind(main_exchange, routing_key="iam.#")
        self._queue = queue
        return queue

    async def start(self) -> None:
        self._connection = await aio_pika.connect_robust(self.settings.rabbitmq_url)
        channel = await self._connection.channel()
        queue = await self.setup_topology(channel)
        self._consumer_tag = await queue.consume(self.process_message)
        logger.info("Audit consumer listening on queue '%s'", self.settings.rabbitmq_queue)

    async def handle_envelope(self, envelope: EventEnvelope[BaseEventPayload]) -> None:
        """Process a parsed EventEnvelope inside an idempotent database transaction."""
        event_id_str = str(envelope.event_id)
        async with self.session_factory() as session:
            existing_proc = await session.get(ProcessedEvent, event_id_str)
            if existing_proc is not None:
                logger.debug("Skipping duplicate audit event %s", event_id_str)
                return

            ingest_req = envelope_to_audit_request(envelope)
            await append_audit_event(
                session,
                ingest_req,
                source="rabbitmq",
                auth_failure_threshold=self.settings.auth_failure_threshold,
                auth_failure_window_seconds=self.settings.auth_failure_window_seconds,
                record_processed_event_type=envelope.event_type.value,
            )

    async def process_message(self, message: AbstractIncomingMessage) -> None:
        """Decode, deduplicate, persist, and ack/retry/DLQ an incoming AMQP message."""
        try:
            envelope = parse_event(message.body)
        except Exception as exc:
            logger.exception("Malformed IAM event sent to audit DLQ: %s", exc)
            await self._send_to_dlq(message, reason="validation_error")
            await message.ack()
            return

        try:
            await self.handle_envelope(envelope)
        except Exception as exc:
            headers = dict(message.headers or {})
            retry_count = int(headers.get("x-retry-count", 0))
            if retry_count < self.settings.rabbitmq_max_retries:
                next_retry = retry_count + 1
                logger.warning(
                    "Audit handler failed for %s (%s); retry %d/%d",
                    envelope.event_id,
                    exc,
                    next_retry,
                    self.settings.rabbitmq_max_retries,
                )
                await self._send_to_retry(message, next_retry)
            else:
                logger.error(
                    "Audit handler exhausted retries for %s (%s); routing to DLQ",
                    envelope.event_id,
                    exc,
                )
                await self._send_to_dlq(message, reason="max_retries_exceeded")
            await message.ack()
            return

        await message.ack()

    async def _send_to_retry(self, message: AbstractIncomingMessage, retry_count: int) -> None:
        if self._retry_exchange is None:
            raise RuntimeError("Retry exchange is not initialized")
        headers = dict(message.headers or {})
        headers["x-retry-count"] = retry_count
        msg = Message(
            body=message.body,
            content_type=message.content_type or "application/json",
            delivery_mode=DeliveryMode.PERSISTENT,
            message_id=message.message_id,
            correlation_id=message.correlation_id,
            type=message.type,
            headers=headers,
        )
        await self._retry_exchange.publish(msg, routing_key=self.settings.rabbitmq_queue)

    async def _send_to_dlq(self, message: AbstractIncomingMessage, reason: str) -> None:
        if self._dlx_exchange is None:
            raise RuntimeError("DLX exchange is not initialized")
        headers = dict(message.headers or {})
        headers["x-dlq-reason"] = reason
        msg = Message(
            body=message.body,
            content_type=message.content_type or "application/json",
            delivery_mode=DeliveryMode.PERSISTENT,
            message_id=message.message_id,
            correlation_id=message.correlation_id,
            type=message.type,
            headers=headers,
        )
        await self._dlx_exchange.publish(msg, routing_key=self.settings.rabbitmq_queue)

    async def close(self) -> None:
        if self._queue is not None and self._consumer_tag is not None:
            await self._queue.cancel(self._consumer_tag)
        if self._channel is not None and not self._channel.is_closed:
            await self._channel.close()
        if self._connection is not None and not self._connection.is_closed:
            await self._connection.close()
        self._consumer_tag = None
        self._queue = None
        self._channel = None
        self._connection = None
