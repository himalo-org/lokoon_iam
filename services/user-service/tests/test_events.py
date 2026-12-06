"""Tests for RabbitMQ outbox publishing and idempotent/out-of-order IAM event consumption."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from aio_pika import ExchangeType
from lokoon_events.events import (
    IamEventType,
    OrganizationLifecyclePayload,
    OrganizationMemberPayload,
    PermissionUpdatedPayload,
    RoleMembershipPayload,
    UserCreatedPayload,
    UserDeletedPayload,
    UserMergedPayload,
    UserReactivatedPayload,
    UserSuspendedPayload,
    UserVerifiedPayload,
    build_event,
)
from lokoon_events.rabbitmq import RabbitMQConfig, RabbitMQConsumer, RabbitMQPublisher
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.models import (
    ExternalIdentityMappingModel,
    OutboxEventModel,
    ProcessedEventModel,
    UserOrganizationMembershipProjectionModel,
    UserPermissionsProjectionModel,
    UserProfileModel,
)
from app.schemas import UserCreateRequest
from app.services.consumer import IamEventProcessor
from app.services.outbox import OutboxRelay
from app.services.user_service import create_user_profile


@dataclass
class _FakeConfirm:
    delivery_tag: int | None = 1


class _FakeExchange:
    def __init__(self, fail: bool = False) -> None:
        self.published: list[tuple[Any, str]] = []
        self.fail = fail

    async def publish(self, message: Any, routing_key: str, mandatory: bool = False) -> Any:
        if self.fail:
            raise ConnectionError("broker unavailable")
        self.published.append((message, routing_key))
        return _FakeConfirm(delivery_tag=len(self.published))


class _FakeChannel:
    def __init__(self, exchange: _FakeExchange) -> None:
        self.exchange = exchange
        self.is_closed = False

    async def declare_exchange(
        self, name: str, ex_type: ExchangeType, durable: bool = True
    ) -> _FakeExchange:
        return self.exchange

    async def close(self) -> None:
        self.is_closed = True


class _FakeIncomingMessage:
    def __init__(self, body: bytes, headers: dict[str, Any] | None = None) -> None:
        self.body = body
        self.headers = headers or {}
        self.content_type = "application/json"
        self.message_id = str(uuid4())
        self.correlation_id = "corr-test"
        self.type = "iam.event"
        self.acked = False

    async def ack(self) -> None:
        self.acked = True


async def test_outbox_relay_publishes_and_handles_failures(
    db_engine_and_factory: tuple[AsyncEngine, async_sessionmaker[AsyncSession]],
) -> None:
    _, factory = db_engine_and_factory

    async with factory() as session:
        user = await create_user_profile(
            session,
            UserCreateRequest(username="outbox_u", email="outbox@lokoon.io"),
        )

    # First run with failing broker increments attempts and keeps pending
    failing_exchange = _FakeExchange(fail=True)
    pub_fail = RabbitMQPublisher(RabbitMQConfig())
    await pub_fail.attach_channel(_FakeChannel(failing_exchange))  # type: ignore[arg-type]
    relay_fail = OutboxRelay(session_factory=factory, publisher=pub_fail)
    assert await relay_fail.publish_pending_batch() == 0

    async with factory() as session:
        row = (
            await session.execute(
                select(OutboxEventModel).where(
                    OutboxEventModel.aggregate_id == str(user.global_user_id)
                )
            )
        ).scalar_one()
        assert row.status == "pending"
        assert row.attempts == 1
        row.next_attempt_at = None
        await session.commit()

    # Second run with healthy broker publishes and marks published
    ok_exchange = _FakeExchange(fail=False)
    pub_ok = RabbitMQPublisher(RabbitMQConfig())
    await pub_ok.attach_channel(_FakeChannel(ok_exchange))  # type: ignore[arg-type]
    relay_ok = OutboxRelay(session_factory=factory, publisher=pub_ok)
    assert await relay_ok.publish_pending_batch() == 1
    assert len(ok_exchange.published) == 1
    assert ok_exchange.published[0][1] == "iam.user.created"

    async with factory() as session:
        row = (
            await session.execute(
                select(OutboxEventModel).where(
                    OutboxEventModel.aggregate_id == str(user.global_user_id)
                )
            )
        ).scalar_one()
        assert row.status == "published"
        assert row.published_at is not None


async def test_idempotent_and_out_of_order_iam_event_consumption(
    db_engine_and_factory: tuple[AsyncEngine, async_sessionmaker[AsyncSession]],
) -> None:
    _, factory = db_engine_and_factory
    processor = IamEventProcessor(factory)
    uid = uuid4()
    kc_id = uuid4()

    # 1. Out-of-order: iam.user.suspended (v=3) arrives BEFORE iam.user.created (v=1)
    suspend_evt = build_event(
        event_type=IamEventType.USER_SUSPENDED,
        aggregate_id=str(uid),
        aggregate_version=3,
        correlation_id="corr-1",
        producer="iam-management-api",
        payload=UserSuspendedPayload(
            user_id=str(uid),
            reason_code="security_investigation",
        ),
    )
    created_evt = build_event(
        event_type=IamEventType.USER_CREATED,
        aggregate_id=str(uid),
        aggregate_version=1,
        correlation_id="corr-1",
        producer="iam-management-api",
        payload=UserCreatedPayload(
            user_id=str(uid),
            keycloak_id=str(kc_id),
            username="late_arrival",
            email_verified=False,
            status="pending_verification",
            roles=["user"],
        ),
    )

    assert await processor.handle_event(suspend_evt) is True
    # Duplicate delivery of exact same event_id MUST be ignored idempotently
    assert await processor.handle_event(suspend_evt) is False

    # Now late iam.user.created (v=1) arrives: fills username/kc_id without regressing status!
    assert await processor.handle_event(created_evt) is True

    async with factory() as session:
        user = (
            await session.execute(
                select(UserProfileModel).where(UserProfileModel.global_user_id == uid)
            )
        ).scalar_one()
        assert user.status == "suspended"
        assert user.account_status_reason == "security_investigation"
        assert user.username == "late_arrival"
        assert user.keycloak_user_id == kc_id

        processed_rows = (await session.execute(select(ProcessedEventModel))).scalars().all()
        assert len(processed_rows) == 2

    # 2. Verify & Reactivate
    reactivate_evt = build_event(
        event_type=IamEventType.USER_REACTIVATED,
        aggregate_id=str(uid),
        aggregate_version=4,
        correlation_id="corr-2",
        producer="iam-management-api",
        payload=UserReactivatedPayload(user_id=str(uid)),
    )
    verified_evt = build_event(
        event_type=IamEventType.USER_VERIFIED,
        aggregate_id=str(uid),
        aggregate_version=5,
        correlation_id="corr-2",
        producer="iam-management-api",
        payload=UserVerifiedPayload(
            user_id=str(uid),
            verification_channel="email",
            verification_level="email_verified",
        ),
    )
    assert await processor.handle_event(reactivate_evt) is True
    assert await processor.handle_event(verified_evt) is True

    async with factory() as session:
        user = (
            await session.execute(
                select(UserProfileModel).where(UserProfileModel.global_user_id == uid)
            )
        ).scalar_one()
        assert user.status == "active"
        assert user.email_verified is True
        assert "email" in user.verified_factors

    # 3. Organization membership out-of-order + role/permission projections via RabbitMQConsumer
    org_id = uuid4()
    consumer = RabbitMQConsumer(
        config=RabbitMQConfig(queue_name="user-service.iam.events"),
        handler=lambda e: processor.handle_event(e),  # type: ignore[arg-type, return-value]
    )

    member_removed_v2 = build_event(
        event_type=IamEventType.ORGANIZATION_MEMBER_REMOVED,
        aggregate_id=str(org_id),
        aggregate_version=2,
        correlation_id="corr-3",
        producer="iam-management-api",
        payload=OrganizationMemberPayload(organization_id=str(org_id), user_id=str(uid)),
    )
    member_added_v1 = build_event(
        event_type=IamEventType.ORGANIZATION_MEMBER_ADDED,
        aggregate_id=str(org_id),
        aggregate_version=1,
        correlation_id="corr-3",
        producer="iam-management-api",
        payload=OrganizationMemberPayload(
            organization_id=str(org_id), user_id=str(uid), roles=["organization.editor"]
        ),
    )

    msg_v2 = _FakeIncomingMessage(member_removed_v2.to_json_bytes())
    msg_v1 = _FakeIncomingMessage(member_added_v1.to_json_bytes())
    await consumer.process_message(msg_v2)  # type: ignore[arg-type]
    await consumer.process_message(msg_v1)  # type: ignore[arg-type]
    assert msg_v2.acked is True
    assert msg_v1.acked is True

    async with factory() as session:
        membership = (
            await session.execute(
                select(UserOrganizationMembershipProjectionModel).where(
                    UserOrganizationMembershipProjectionModel.user_id == uid,
                    UserOrganizationMembershipProjectionModel.organization_id == org_id,
                )
            )
        ).scalar_one()
        assert membership.status == "removed"

    # Re-add at v=3 + org lifecycle metadata + role/permission projections
    member_added_v3 = build_event(
        event_type=IamEventType.ORGANIZATION_MEMBER_ADDED,
        aggregate_id=str(org_id),
        aggregate_version=3,
        correlation_id="corr-4",
        producer="iam-management-api",
        payload=OrganizationMemberPayload(
            organization_id=str(org_id), user_id=str(uid), roles=["organization.admin"]
        ),
    )
    org_updated = build_event(
        event_type=IamEventType.ORGANIZATION_UPDATED,
        aggregate_id=str(org_id),
        aggregate_version=4,
        correlation_id="corr-4",
        producer="iam-management-api",
        payload=OrganizationLifecyclePayload(
            organization_id=str(org_id), slug="lokoon-hq", name="Lokoon HQ"
        ),
    )
    role_assigned = build_event(
        event_type=IamEventType.ROLE_ASSIGNED,
        aggregate_id=str(uid),
        aggregate_version=1,
        correlation_id="corr-4",
        producer="iam-management-api",
        payload=RoleMembershipPayload(
            role_id=str(uuid4()),
            role_name="events.organizer",
            subject_id=str(uid),
            scope="client",
            client_id="events",
        ),
    )
    perm_updated = build_event(
        event_type=IamEventType.PERMISSION_UPDATED,
        aggregate_id="perm-events-create",
        aggregate_version=1,
        correlation_id="corr-4",
        producer="iam-management-api",
        payload=PermissionUpdatedPayload(
            permission_key="events:create",
            resource="events",
            action="create",
            affected_roles=["events.organizer"],
        ),
    )

    for evt in (member_added_v3, org_updated, role_assigned, perm_updated):
        await processor.handle_event(evt)

    async with factory() as session:
        membership = (
            await session.execute(
                select(UserOrganizationMembershipProjectionModel).where(
                    UserOrganizationMembershipProjectionModel.user_id == uid,
                    UserOrganizationMembershipProjectionModel.organization_id == org_id,
                )
            )
        ).scalar_one()
        assert membership.status == "active"
        assert membership.organization_slug == "lokoon-hq"
        assert membership.organization_name == "Lokoon HQ"

        perm = (
            await session.execute(
                select(UserPermissionsProjectionModel).where(
                    UserPermissionsProjectionModel.user_id == uid,
                    UserPermissionsProjectionModel.service_scope == "events",
                )
            )
        ).scalar_one()
        assert "events.organizer" in perm.client_roles
        assert "events:create" in perm.effective_permissions

    # 4. Merge & Delete lifecycle events
    surviving_id = uuid4()
    merge_evt = build_event(
        event_type=IamEventType.USER_MERGED,
        aggregate_id=str(uid),
        aggregate_version=6,
        correlation_id="corr-5",
        producer="iam-management-api",
        payload=UserMergedPayload(
            surviving_user_id=str(surviving_id),
            merged_source_user_id=str(uid),
        ),
    )
    await processor.handle_event(merge_evt)

    async with factory() as session:
        merged_user = (
            await session.execute(
                select(UserProfileModel).where(UserProfileModel.global_user_id == uid)
            )
        ).scalar_one()
        assert merged_user.status == "merged"
        assert merged_user.account_status_reason == f"merged_into:{surviving_id}"

        ext = (
            await session.execute(
                select(ExternalIdentityMappingModel).where(
                    ExternalIdentityMappingModel.user_id == surviving_id,
                    ExternalIdentityMappingModel.provider == "merged_user",
                )
            )
        ).scalar_one()
        assert ext.provider_subject == str(uid)

    # Delete surviving user via event
    delete_evt = build_event(
        event_type=IamEventType.USER_DELETED,
        aggregate_id=str(surviving_id),
        aggregate_version=7,
        correlation_id="corr-6",
        producer="iam-management-api",
        payload=UserDeletedPayload(user_id=str(surviving_id), deletion_mode="anonymized"),
    )
    await processor.handle_event(delete_evt)

    async with factory() as session:
        deleted_user = (
            await session.execute(
                select(UserProfileModel).where(
                    UserProfileModel.global_user_id == surviving_id
                )
            )
        ).scalar_one()
        assert deleted_user.status == "deleted"
        assert deleted_user.anonymized_at is not None
