"""Unit tests for IAM event contracts, deduplication, and RabbitMQ helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

import pytest
from aio_pika import DeliveryMode, ExchangeType
from lokoon_events import (
    EVENT_PAYLOAD_REGISTRY,
    EventPublishError,
    IamEventType,
    InMemoryDeduplicationStore,
    RabbitMQConfig,
    RabbitMQConsumer,
    RabbitMQPublisher,
    RedisDeduplicationStore,
    build_event,
    parse_event,
)
from pydantic import ValidationError

SAMPLE_PAYLOADS: dict[IamEventType, dict[str, Any]] = {
    IamEventType.USER_CREATED: {"user_id": "u-1", "keycloak_id": "kc-1", "username": "alice"},
    IamEventType.USER_UPDATED: {"user_id": "u-1", "changed_fields": ["display_name"]},
    IamEventType.USER_VERIFIED: {
        "user_id": "u-1",
        "verification_channel": "email",
        "verification_level": "email_verified",
    },
    IamEventType.USER_SUSPENDED: {"user_id": "u-1", "reason_code": "abuse_detected"},
    IamEventType.USER_REACTIVATED: {"user_id": "u-1", "reactivated_by": "admin-1"},
    IamEventType.USER_DELETED: {"user_id": "u-1", "deletion_mode": "soft_delete"},
    IamEventType.USER_MERGED: {"surviving_user_id": "u-1", "merged_source_user_id": "u-2"},
    IamEventType.ROLE_CREATED: {"role_id": "r-1", "role_name": "events.organizer"},
    IamEventType.ROLE_UPDATED: {"role_id": "r-1", "role_name": "events.organizer", "permissions": ["events:create"]},
    IamEventType.ROLE_DELETED: {"role_id": "r-1", "role_name": "events.organizer"},
    IamEventType.ROLE_ASSIGNED: {"role_id": "r-1", "role_name": "events.organizer", "subject_id": "u-1"},
    IamEventType.ROLE_REVOKED: {"role_id": "r-1", "role_name": "events.organizer", "subject_id": "u-1"},
    IamEventType.PERMISSION_UPDATED: {"permission_key": "events:publish", "resource": "events", "action": "publish"},
    IamEventType.GROUP_MEMBER_ADDED: {"group_id": "g-1", "group_name": "moderators", "user_id": "u-1"},
    IamEventType.GROUP_MEMBER_REMOVED: {"group_id": "g-1", "group_name": "moderators", "user_id": "u-1"},
    IamEventType.SESSION_REVOKED: {"user_id": "u-1", "session_id": "s-1", "revoke_all": False},
    IamEventType.CREDENTIALS_CHANGED: {"user_id": "u-1", "credential_type": "totp", "action": "rotated"},
    IamEventType.ORGANIZATION_CREATED: {"organization_id": "o-1", "slug": "acme", "name": "Acme"},
    IamEventType.ORGANIZATION_UPDATED: {"organization_id": "o-1", "slug": "acme", "name": "Acme Corp"},
    IamEventType.ORGANIZATION_SUSPENDED: {"organization_id": "o-1", "slug": "acme", "status": "suspended"},
    IamEventType.ORGANIZATION_MEMBER_ADDED: {"organization_id": "o-1", "user_id": "u-1", "roles": ["organization.admin"]},
    IamEventType.ORGANIZATION_MEMBER_REMOVED: {"organization_id": "o-1", "user_id": "u-1"},
    IamEventType.APPLICATION_CREATED: {"application_id": "app-1", "client_id": "lokoon-places-api"},
    IamEventType.APPLICATION_REVOKED: {"application_id": "app-1", "client_id": "lokoon-places-api"},
    IamEventType.SERVICE_ACCOUNT_REVOKED: {"service_account_id": "sa-1", "client_id": "lokoon-places-api"},
    IamEventType.SECURITY_ALERT: {
        "alert_id": "alert-1",
        "severity": "high",
        "category": "brute_force",
        "subject_id": "u-1",
    },
}


def test_all_required_event_types_covered_and_roundtrip() -> None:
    assert len(IamEventType) == 26
    assert set(EVENT_PAYLOAD_REGISTRY.keys()) == set(IamEventType)
    assert set(SAMPLE_PAYLOADS.keys()) == set(IamEventType)

    for event_type, payload in SAMPLE_PAYLOADS.items():
        envelope = build_event(
            event_type=event_type,
            aggregate_id="agg-123",
            aggregate_version=1,
            correlation_id="corr-123",
            causation_id="cause-122",
            producer="lokoon-iam-management-api",
            payload=payload,
        )
        assert envelope.routing_key() == event_type.value
        parsed = parse_event(envelope.to_json_bytes())
        assert parsed.event_id == envelope.event_id
        assert parsed.event_type == event_type
        assert parsed.correlation_id == "corr-123"
        assert parsed.causation_id == "cause-122"
        assert parsed.schema_version == "1.0"


def test_forbidden_secret_fields_rejected() -> None:
    with pytest.raises(ValidationError):
        build_event(
            event_type=IamEventType.USER_CREATED,
            aggregate_id="u-1",
            aggregate_version=1,
            correlation_id="corr-1",
            producer="lokoon-user-service",
            payload={"user_id": "u-1", "password_hash": "argon2$secret"},
        )

    with pytest.raises(ValidationError):
        build_event(
            event_type=IamEventType.SECURITY_ALERT,
            aggregate_id="a-1",
            aggregate_version=1,
            correlation_id="corr-1",
            producer="lokoon-iam-management-api",
            payload={
                "alert_id": "a-1",
                "severity": "critical",
                "category": "leak",
                "details": {"recovery_codes": "abc"},
            },
        )


async def test_in_memory_dedup_store() -> None:
    store = InMemoryDeduplicationStore()
    eid = uuid4()
    assert await store.is_processed(eid) is False
    assert await store.check_and_mark(eid, ttl_seconds=60) is True
    assert await store.is_processed(eid) is True
    assert await store.check_and_mark(eid, ttl_seconds=60) is False


async def test_redis_dedup_store_semantics() -> None:
    import typing

    from lokoon_events.dedup import AsyncRedisLike

    hints = typing.get_type_hints(AsyncRedisLike.set)
    assert "return" in hints

    class FakeRedis:
        def __init__(self) -> None:
            self.data: dict[str, str] = {}

        async def set(self, name: str, value: str, ex: int | None = None, nx: bool = False) -> bool:
            if nx and name in self.data:
                return False
            self.data[name] = value
            return True

        async def exists(self, *names: str) -> int:
            return sum(1 for n in names if n in self.data)

    store = RedisDeduplicationStore(FakeRedis())
    eid = uuid4()
    assert await store.is_processed(eid) is False
    assert await store.check_and_mark(eid) is True
    assert await store.is_processed(eid) is True
    assert await store.check_and_mark(eid) is False


@dataclass
class FakeExchange:
    name: str
    exchange_type: ExchangeType
    durable: bool
    published: list[tuple[Any, str]] = field(default_factory=list)
    confirm_ok: bool = True

    async def publish(self, message: Any, routing_key: str, mandatory: bool = False) -> Any:
        self.published.append((message, routing_key))
        return type("Ack", (), {"delivery_tag": 1 if self.confirm_ok else None})()


@dataclass
class FakeQueue:
    name: str
    durable: bool
    arguments: dict[str, Any] | None = None
    bindings: list[tuple[str, str]] = field(default_factory=list)

    async def bind(self, exchange: FakeExchange, routing_key: str) -> None:
        self.bindings.append((exchange.name, routing_key))

    async def consume(self, callback: Any) -> str:
        return "tag-1"


@dataclass
class FakeChannel:
    exchanges: dict[str, FakeExchange] = field(default_factory=dict)
    queues: dict[str, FakeQueue] = field(default_factory=dict)
    qos_prefetch: int | None = None
    confirm_ok: bool = True

    async def set_qos(self, prefetch_count: int) -> None:
        self.qos_prefetch = prefetch_count

    async def declare_exchange(self, name: str, type: ExchangeType, durable: bool = False) -> FakeExchange:
        ex = FakeExchange(name=name, exchange_type=type, durable=durable, confirm_ok=self.confirm_ok)
        self.exchanges[name] = ex
        return ex

    async def declare_queue(
        self, name: str, durable: bool = False, arguments: dict[str, Any] | None = None
    ) -> FakeQueue:
        q = FakeQueue(name=name, durable=durable, arguments=arguments)
        self.queues[name] = q
        return q


@dataclass
class FakeIncomingMessage:
    body: bytes
    headers: dict[str, Any] = field(default_factory=dict)
    content_type: str = "application/json"
    message_id: str | None = None
    correlation_id: str | None = None
    type: str | None = None
    acked: bool = False

    async def ack(self) -> None:
        self.acked = True


async def test_publisher_confirms_and_persistent_headers() -> None:
    channel = FakeChannel()
    publisher = RabbitMQPublisher(RabbitMQConfig())
    await publisher.attach_channel(channel)  # type: ignore[arg-type]

    event = build_event(
        event_type=IamEventType.USER_CREATED,
        aggregate_id="u-99",
        aggregate_version=1,
        correlation_id="corr-abc",
        producer="lokoon-user-service",
        payload={"user_id": "u-99"},
    )
    await publisher.publish(event)

    ex = channel.exchanges["iam.events"]
    assert ex.durable is True
    assert ex.exchange_type == ExchangeType.TOPIC
    assert len(ex.published) == 1
    msg, routing_key = ex.published[0]
    assert routing_key == "iam.user.created"
    assert msg.delivery_mode == DeliveryMode.PERSISTENT
    assert msg.message_id == str(event.event_id)
    assert msg.correlation_id == "corr-abc"

    # Unconfirmed publish raises EventPublishError
    channel_fail = FakeChannel(confirm_ok=False)
    publisher_fail = RabbitMQPublisher(RabbitMQConfig())
    await publisher_fail.attach_channel(channel_fail)  # type: ignore[arg-type]
    with pytest.raises(EventPublishError):
        await publisher_fail.publish(event)


async def test_consumer_dedup_retry_and_dlq_routing() -> None:
    channel = FakeChannel()
    handled: list[str] = []
    should_fail = False

    async def handler(ev: Any) -> None:
        if should_fail:
            raise RuntimeError("transient db error")
        handled.append(str(ev.event_id))

    config = RabbitMQConfig(queue_name="events.iam.sync", max_retries=2)
    consumer = RabbitMQConsumer(config=config, handler=handler)
    await consumer.setup_topology(channel)  # type: ignore[arg-type]

    event = build_event(
        event_type=IamEventType.ROLE_ASSIGNED,
        aggregate_id="u-1",
        aggregate_version=2,
        correlation_id="corr-1",
        producer="lokoon-iam-management-api",
        payload={"role_id": "r-1", "role_name": "events.organizer", "subject_id": "u-1"},
    )

    # 1. Successful delivery + duplicate delivery skipped
    msg1 = FakeIncomingMessage(body=event.to_json_bytes(), message_id=str(event.event_id))
    msg2 = FakeIncomingMessage(body=event.to_json_bytes(), message_id=str(event.event_id))
    await consumer.process_message(msg1)  # type: ignore[arg-type]
    await consumer.process_message(msg2)  # type: ignore[arg-type]
    assert handled == [str(event.event_id)]
    assert msg1.acked and msg2.acked

    # 2. Failure below max_retries routes to retry exchange
    should_fail = True
    event2 = build_event(
        event_type=IamEventType.USER_SUSPENDED,
        aggregate_id="u-2",
        aggregate_version=3,
        correlation_id="corr-2",
        producer="lokoon-iam-management-api",
        payload={"user_id": "u-2", "reason_code": "fraud"},
    )
    retry_msg = FakeIncomingMessage(body=event2.to_json_bytes(), headers={"x-retry-count": 1})
    await consumer.process_message(retry_msg)  # type: ignore[arg-type]
    assert retry_msg.acked
    retry_pub = channel.exchanges[config.retry_exchange_name].published
    assert len(retry_pub) == 1
    assert retry_pub[0][0].headers["x-retry-count"] == 2

    # 3. Failure at max_retries routes to DLQ
    dlq_msg = FakeIncomingMessage(body=event2.to_json_bytes(), headers={"x-retry-count": 2})
    await consumer.process_message(dlq_msg)  # type: ignore[arg-type]
    assert dlq_msg.acked
    dlq_pub = channel.exchanges[config.dlx_name].published
    assert len(dlq_pub) == 1
    assert dlq_pub[0][0].headers["x-dlq-reason"] == "max_retries_exceeded"

    # 4. Malformed payload goes straight to DLQ
    bad_msg = FakeIncomingMessage(body=b"{not-valid-json")
    await consumer.process_message(bad_msg)  # type: ignore[arg-type]
    assert bad_msg.acked
    assert len(dlq_pub) == 2
    assert dlq_pub[1][0].headers["x-dlq-reason"] == "validation_error"
