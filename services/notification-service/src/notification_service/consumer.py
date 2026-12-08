"""RabbitMQ consumer on notifications.iam.events with retry handling & delivery tracking."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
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

from notification_service.config import Settings
from notification_service.metrics import NOTIF_EVENTS_PROCESSED
from notification_service.models import ProcessedEvent
from notification_service.providers import EmailProvider, WebhookProvider
from notification_service.schemas import SendNotificationRequest
from notification_service.service import (
    delete_push_devices,
    deliver_notification,
    dispatch_matching_webhooks,
    upsert_user_preferences_cache,
)
from notification_service.templates import NotificationTemplateRenderer

logger = logging.getLogger(__name__)

BINDING_KEYS: tuple[str, ...] = (
    "iam.user.#",
    "iam.credentials.#",
    "iam.security.#",
    "iam.organization.#",
    "iam.role.#",
    "iam.session.#",
)


def map_event_to_notifications(
    envelope: EventEnvelope[BaseEventPayload],
) -> tuple[str | None, str | None, dict[str, Any]]:
    """Map an IAM EventEnvelope to (template_key, recipient_id, template_context)."""
    payload: dict[str, Any] = (
        envelope.payload.model_dump(mode="json")
        if hasattr(envelope.payload, "model_dump")
        else dict(envelope.payload)
    )
    et = envelope.event_type

    if et == IamEventType.USER_CREATED:
        if payload.get("email_verified"):
            return None, payload.get("user_id"), payload
        return "email_verification", payload.get("user_id"), payload

    if et == IamEventType.USER_SUSPENDED:
        return "account_suspension", payload.get("user_id"), payload

    if et == IamEventType.USER_DELETED:
        return "account_deletion", payload.get("user_id"), payload

    if et == IamEventType.CREDENTIALS_CHANGED:
        cred_type = str(payload.get("credential_type", "")).lower()
        tpl = "password_change" if cred_type == "password" else "mfa_change"
        return tpl, payload.get("user_id"), payload

    if et == IamEventType.SESSION_REVOKED:
        reason = str(payload.get("reason", "")).lower()
        if payload.get("revoke_all") or reason in {
            "token_reuse",
            "suspicious_session",
            "compromised",
            "impossible_travel",
            "admin_revoked",
        }:
            return "session_revocation", payload.get("user_id"), payload
        return None, payload.get("user_id"), payload

    if et == IamEventType.ROLE_ASSIGNED:
        return "role_assignment", payload.get("subject_id"), payload

    if et == IamEventType.ROLE_REVOKED:
        return "role_revocation", payload.get("subject_id"), payload

    if et == IamEventType.ORGANIZATION_MEMBER_ADDED:
        return "org_invitation", payload.get("user_id"), payload

    if et == IamEventType.ORGANIZATION_MEMBER_REMOVED:
        return (
            "org_membership_change",
            payload.get("user_id"),
            {"change_type": "removed", **payload},
        )

    if et == IamEventType.SECURITY_ALERT:
        category = str(payload.get("category", "")).lower()
        tpl = "suspicious_login" if "login" in category else "security_alert"
        return tpl, payload.get("subject_id"), payload

    return None, payload.get("user_id"), payload


class NotificationEventConsumer:
    """Async RabbitMQ consumer for `notifications.iam.events` with idempotent dedup & retry."""

    def __init__(
        self,
        settings: Settings,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        renderer: NotificationTemplateRenderer,
        email_provider: EmailProvider,
        webhook_provider: WebhookProvider,
    ) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self.renderer = renderer
        self.email_provider = email_provider
        self.webhook_provider = webhook_provider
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
        for key in BINDING_KEYS:
            await queue.bind(main_exchange, routing_key=key)

        self._queue = queue
        return queue

    async def start(self) -> None:
        self._connection = await aio_pika.connect_robust(self.settings.rabbitmq_url)
        channel = await self._connection.channel()
        queue = await self.setup_topology(channel)
        self._consumer_tag = await queue.consume(self.process_message)
        logger.info("Notification consumer listening on queue '%s'", self.settings.rabbitmq_queue)

    async def handle_envelope(self, envelope: EventEnvelope[BaseEventPayload]) -> None:
        """Process a parsed IAM EventEnvelope idempotently."""
        event_id_str = str(envelope.event_id)
        async with self.session_factory() as session:
            if await session.get(ProcessedEvent, event_id_str) is not None:
                NOTIF_EVENTS_PROCESSED.labels(
                    event_type=envelope.event_type.value, outcome="duplicate"
                ).inc()
                return

            template_key, recipient_id, ctx = map_event_to_notifications(envelope)

            if envelope.event_type == IamEventType.USER_DELETED and recipient_id:
                # A deleted account must not keep receiving pushes on its old phones.
                await delete_push_devices(session, user_ids=[str(recipient_id)])

            if envelope.event_type == IamEventType.USER_CREATED and recipient_id:
                await upsert_user_preferences_cache(session, user_id=str(recipient_id))

            if template_key is not None and recipient_id:
                # Always create in-app notification for the affected user
                in_app_rec = await deliver_notification(
                    session,
                    SendNotificationRequest(
                        channel="in_app",
                        template_key=template_key,
                        locale="en",
                        recipient_id=str(recipient_id),
                        correlation_id=envelope.correlation_id,
                        event_id=event_id_str,
                        context=ctx,
                    ),
                    settings=self.settings,
                    renderer=self.renderer,
                    email_provider=self.email_provider,
                    webhook_provider=self.webhook_provider,
                )
                if in_app_rec.status == "failed":
                    logger.warning("In-app notification failed for %s: %s", event_id_str, in_app_rec.error_detail)

                # Deliver email if user email is cached in user_notification_preferences_cache
                from notification_service.models import UserNotificationPreferencesCache

                prefs = await session.get(UserNotificationPreferencesCache, str(recipient_id))
                if prefs is not None and prefs.email and prefs.email_enabled:
                    email_rec = await deliver_notification(
                        session,
                        SendNotificationRequest(
                            channel="email",
                            template_key=template_key,
                            locale=prefs.preferred_language or "en",
                            recipient_id=str(recipient_id),
                            recipient_address=prefs.email,
                            correlation_id=envelope.correlation_id,
                            event_id=event_id_str,
                            context=ctx,
                        ),
                        settings=self.settings,
                        renderer=self.renderer,
                        email_provider=self.email_provider,
                        webhook_provider=self.webhook_provider,
                    )
                    if email_rec.status == "failed":
                        raise RuntimeError(
                            f"Email delivery failed for event {event_id_str}: {email_rec.error_detail}"
                        )

            # Dispatch subscribed webhooks for any matching event
            await dispatch_matching_webhooks(
                session,
                event_type=envelope.event_type.value,
                template_key=template_key or "security_alert",
                correlation_id=envelope.correlation_id,
                event_id=event_id_str,
                recipient_id=str(recipient_id) if recipient_id else None,
                context=ctx,
                settings=self.settings,
                renderer=self.renderer,
                email_provider=self.email_provider,
                webhook_provider=self.webhook_provider,
            )

            session.add(
                ProcessedEvent(
                    event_id=event_id_str,
                    event_type=envelope.event_type.value,
                    consumer_name="notification-service",
                    processed_at=datetime.now(UTC),
                )
            )
            await session.commit()
            NOTIF_EVENTS_PROCESSED.labels(
                event_type=envelope.event_type.value, outcome="processed"
            ).inc()

    async def process_message(self, message: AbstractIncomingMessage) -> None:
        try:
            envelope = parse_event(message.body)
        except Exception as exc:
            logger.exception("Malformed IAM event sent to notification DLQ: %s", exc)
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
                    "Notification handler failed for %s (%s); retry %d/%d",
                    envelope.event_id,
                    exc,
                    next_retry,
                    self.settings.rabbitmq_max_retries,
                )
                await self._send_to_retry(message, next_retry)
            else:
                logger.error(
                    "Notification handler exhausted retries for %s (%s); routing to DLQ",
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
