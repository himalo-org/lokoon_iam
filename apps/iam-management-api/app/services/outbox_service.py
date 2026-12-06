"""Transactional Outbox enqueueing, RabbitMQ relay, and idempotent consumer handler."""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from lokoon_auth import get_correlation_id
from lokoon_events import (
    BaseEventPayload,
    EventEnvelope,
    IamEventType,
    RabbitMQConfig,
    RabbitMQConsumer,
    RabbitMQPublisher,
    build_event,
)
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.observability import OUTBOX_PUBLISHED_TOTAL
from app.models.iam import (
    GroupMember,
    OrganizationMember,
    OutboxEvent,
    ProcessedEvent,
    ScopedAssignment,
)

logger = logging.getLogger(__name__)


async def enqueue_outbox_event(
    session: AsyncSession,
    *,
    event_type: IamEventType | str,
    aggregate_type: str,
    aggregate_id: str,
    aggregate_version: int,
    payload: BaseEventPayload | dict[str, Any],
    correlation_id: str | None = None,
    causation_id: str | None = None,
) -> OutboxEvent:
    """Validate an EventEnvelope with lokoon-event-contracts and persist an OutboxEvent in the current DB transaction."""
    cid = correlation_id or get_correlation_id() or str(uuid.uuid4())
    envelope = build_event(
        event_type=event_type,
        aggregate_id=aggregate_id,
        aggregate_version=max(aggregate_version, 1),
        correlation_id=cid,
        causation_id=causation_id,
        producer="lokoon-iam-management-api",
        payload=payload,
    )
    payload_dict = (
        envelope.payload.model_dump(mode="json")
        if isinstance(envelope.payload, BaseEventPayload)
        else dict(envelope.payload)
    )
    record = OutboxEvent(
        event_id=envelope.event_id,
        event_type=envelope.event_type.value,
        aggregate_type=aggregate_type,
        aggregate_id=envelope.aggregate_id,
        aggregate_version=envelope.aggregate_version,
        correlation_id=envelope.correlation_id,
        causation_id=envelope.causation_id,
        routing_key=envelope.routing_key(),
        payload=payload_dict,
        status="pending",
    )
    session.add(record)
    return record


async def publish_pending_outbox_batch(
    session: AsyncSession,
    publisher: RabbitMQPublisher,
    *,
    batch_size: int = 50,
) -> int:
    """Publish pending outbox events and mark them published (or schedule retry)."""
    now = datetime.now(UTC)
    stmt = (
        select(OutboxEvent)
        .where(
            OutboxEvent.status == "pending",
            (OutboxEvent.next_retry_at.is_(None)) | (OutboxEvent.next_retry_at <= now),
        )
        .order_by(OutboxEvent.created_at.asc())
        .limit(batch_size)
        .with_for_update(skip_locked=True)
    )
    events = list((await session.execute(stmt)).scalars())
    published_count = 0

    for record in events:
        try:
            envelope = build_event(
                event_id=record.event_id,
                event_type=record.event_type,
                aggregate_id=record.aggregate_id,
                aggregate_version=record.aggregate_version,
                correlation_id=record.correlation_id,
                causation_id=record.causation_id,
                producer="lokoon-iam-management-api",
                payload=record.payload,
                timestamp=record.created_at,
            )
            await publisher.publish(envelope)
            record.status = "published"
            record.published_at = datetime.now(UTC)
            record.last_error = None
            OUTBOX_PUBLISHED_TOTAL.labels(event_type=record.event_type, status="published").inc()
            published_count += 1
        except Exception as exc:
            record.attempts += 1
            record.last_error = str(exc)[:1000]
            if record.attempts >= 10:
                record.status = "failed"
                OUTBOX_PUBLISHED_TOTAL.labels(event_type=record.event_type, status="failed").inc()
            else:
                backoff_s = min(2 ** record.attempts, 300)
                record.next_retry_at = datetime.now(UTC) + timedelta(seconds=backoff_s)
            logger.warning("Failed publishing outbox event %s: %s", record.event_id, exc)

    await session.commit()
    return published_count


class OutboxRelayWorker:
    """Background polling relay for transactional outbox events."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        publisher: RabbitMQPublisher,
        poll_interval_seconds: float = 2.0,
    ) -> None:
        self.session_factory = session_factory
        self.publisher = publisher
        self.poll_interval_seconds = poll_interval_seconds
        self._stop_event = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._run(), name="iam-outbox-relay")

    async def stop(self) -> None:
        self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _run(self) -> None:
        while not self._stop_event.is_set():
            try:
                async with self.session_factory() as session:
                    await publish_pending_outbox_batch(session, self.publisher)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Outbox relay iteration failed: %s", exc)
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.poll_interval_seconds)
            except TimeoutError:
                pass


class DatabaseDeduplicationStore:
    """PostgreSQL processed_events deduplication store implementing EventDeduplicationStore."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        consumer_name: str = "iam-management-api",
    ) -> None:
        self.session_factory = session_factory
        self.consumer_name = consumer_name

    async def is_processed(self, event_id: uuid.UUID) -> bool:
        async with self.session_factory() as session:
            existing = (
                await session.execute(
                    select(ProcessedEvent.event_id).where(ProcessedEvent.event_id == event_id)
                )
            ).scalar_one_or_none()
            return existing is not None

    async def mark_processed(self, event_id: uuid.UUID, ttl_seconds: int = 86400) -> None:
        async with self.session_factory() as session:
            existing = (
                await session.execute(
                    select(ProcessedEvent).where(ProcessedEvent.event_id == event_id)
                )
            ).scalar_one_or_none()
            if existing is None:
                session.add(
                    ProcessedEvent(
                        event_id=event_id,
                        event_type="iam.event",
                        consumer_name=self.consumer_name,
                    )
                )
                await session.commit()


async def handle_inbound_iam_event(
    session: AsyncSession,
    event: EventEnvelope[BaseEventPayload],
) -> None:
    """Handle inbound iam.events idempotently (e.g., user deletion cleanup)."""
    already = (
        await session.execute(
            select(ProcessedEvent.event_id).where(ProcessedEvent.event_id == event.event_id)
        )
    ).scalar_one_or_none()
    if already is not None:
        return

    payload = (
        event.payload.model_dump()
        if isinstance(event.payload, BaseEventPayload)
        else dict(event.payload)
    )

    if event.event_type == IamEventType.USER_DELETED:
        raw_uid = payload.get("user_id")
        if raw_uid:
            uid = uuid.UUID(str(raw_uid))
            now = datetime.now(UTC)
            assignments = list(
                (
                    await session.execute(
                        select(ScopedAssignment).where(
                            ScopedAssignment.user_id == uid,
                            ScopedAssignment.revoked_at.is_(None),
                        )
                    )
                ).scalars()
            )
            for item in assignments:
                item.revoked_at = now

            members = list(
                (
                    await session.execute(
                        select(OrganizationMember).where(OrganizationMember.user_id == uid)
                    )
                ).scalars()
            )
            for m in members:
                m.status = "removed"

            gmembers = list(
                (await session.execute(select(GroupMember).where(GroupMember.user_id == uid))).scalars()
            )
            for gm in gmembers:
                await session.delete(gm)

    session.add(
        ProcessedEvent(
            event_id=event.event_id,
            event_type=event.event_type.value,
            consumer_name="iam-management-api",
        )
    )
    await session.commit()


def create_rabbitmq_consumer(
    rabbitmq_url: str,
    session_factory: async_sessionmaker[AsyncSession],
) -> RabbitMQConsumer:
    config = RabbitMQConfig(
        url=rabbitmq_url,
        queue_name="iam.management.events",
        dlq_name="iam.management.events.dlq",
        retry_queue_name="iam.management.events.retry",
        binding_keys=("iam.user.deleted", "iam.user.merged", "iam.user.suspended"),
    )

    async def _handler(event: EventEnvelope[BaseEventPayload]) -> None:
        async with session_factory() as session:
            await handle_inbound_iam_event(session, event)

    return RabbitMQConsumer(
        config=config,
        handler=_handler,
        dedup_store=DatabaseDeduplicationStore(session_factory),
    )
