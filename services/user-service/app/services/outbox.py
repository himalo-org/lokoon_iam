"""Transactional outbox publisher worker for User Service domain events."""

from __future__ import annotations

import asyncio
import logging
from datetime import timedelta

from lokoon_events.events import build_event
from lokoon_events.rabbitmq import RabbitMQConfig, RabbitMQPublisher
from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import Settings
from app.models import OutboxEventModel, utc_now
from app.telemetry import OUTBOX_EVENTS_FAILED_TOTAL, OUTBOX_EVENTS_PUBLISHED_TOTAL

logger = logging.getLogger(__name__)


class OutboxRelay:
    """Polls outbox_events and publishes pending events via RabbitMQPublisher."""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        publisher: RabbitMQPublisher,
        poll_interval_seconds: float = 1.0,
        batch_size: int = 50,
        max_attempts: int = 10,
    ) -> None:
        self._session_factory = session_factory
        self._publisher = publisher
        self._poll_interval = poll_interval_seconds
        self._batch_size = batch_size
        self._max_attempts = max_attempts
        self._stop_event = asyncio.Event()

    async def publish_pending_batch(self) -> int:
        """Publish one batch of pending outbox events. Returns number published."""
        now = utc_now()
        published_count = 0

        async with self._session_factory() as session:
            stmt = (
                select(OutboxEventModel)
                .where(
                    and_(
                        OutboxEventModel.status == "pending",
                        or_(
                            OutboxEventModel.next_attempt_at.is_(None),
                            OutboxEventModel.next_attempt_at <= now,
                        ),
                    )
                )
                .order_by(OutboxEventModel.created_at.asc())
                .limit(self._batch_size)
            )
            rows = list((await session.execute(stmt)).scalars().all())
            if not rows:
                return 0

            for row in rows:
                try:
                    envelope = build_event(
                        event_id=row.id,
                        event_type=row.event_type,
                        aggregate_id=row.aggregate_id,
                        aggregate_version=row.aggregate_version,
                        correlation_id=row.correlation_id,
                        causation_id=row.causation_id,
                        producer="user-service",
                        payload=row.payload,
                        timestamp=row.created_at,
                    )
                    await self._publisher.publish(envelope)
                    row.status = "published"
                    row.published_at = utc_now()
                    row.last_error = None
                    published_count += 1
                    OUTBOX_EVENTS_PUBLISHED_TOTAL.labels(event_type=row.event_type).inc()
                except Exception as exc:
                    row.attempts += 1
                    row.last_error = str(exc)[:1000]
                    OUTBOX_EVENTS_FAILED_TOTAL.labels(event_type=row.event_type).inc()
                    if row.attempts >= self._max_attempts:
                        row.status = "failed"
                    else:
                        backoff = min(300, 2 ** min(row.attempts, 8))
                        row.next_attempt_at = utc_now() + timedelta(seconds=backoff)
                    logger.warning(
                        "Failed to publish outbox event %s (%s), attempt %d: %s",
                        row.id,
                        row.event_type,
                        row.attempts,
                        exc,
                    )
            await session.commit()

        return published_count

    async def run_forever(self) -> None:
        while not self._stop_event.is_set():
            try:
                published = await self.publish_pending_batch()
                if published >= self._batch_size:
                    continue
            except Exception as exc:
                logger.exception("Outbox relay loop error: %s", exc)
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self._poll_interval)
            except TimeoutError:
                pass

    def stop(self) -> None:
        self._stop_event.set()


def build_outbox_publisher(settings: Settings) -> RabbitMQPublisher:
    config = RabbitMQConfig(url=settings.resolved_rabbitmq_url)
    return RabbitMQPublisher(config=config)
