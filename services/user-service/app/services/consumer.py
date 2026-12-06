"""Idempotent and out-of-order-safe RabbitMQ IAM event consumer for User Service."""

from __future__ import annotations

import logging
from uuid import UUID

from lokoon_events.dedup import InMemoryDeduplicationStore
from lokoon_events.events import (
    BaseEventPayload,
    CredentialsChangedPayload,
    EventEnvelope,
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
    UserUpdatedPayload,
    UserVerifiedPayload,
)
from lokoon_events.rabbitmq import RabbitMQConfig, RabbitMQConsumer
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import Settings
from app.models import (
    ExternalIdentityMappingModel,
    ProcessedEventModel,
    UserOrganizationMembershipProjectionModel,
    UserPermissionsProjectionModel,
    UserProfileModel,
    utc_now,
)
from app.services.user_service import _parse_uuid_safe
from app.telemetry import CONSUMED_IAM_EVENTS_TOTAL

logger = logging.getLogger(__name__)


class IamEventProcessor:
    """Applies IAM domain events to local projections and user lifecycle state idempotently."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    async def _claim_event(
        self, session: AsyncSession, event: EventEnvelope[BaseEventPayload]
    ) -> bool:
        """Atomically record event_id in processed_events; return False if duplicate."""
        stmt = (
            pg_insert(ProcessedEventModel)
            .values(
                event_id=event.event_id,
                event_type=event.event_type.value,
                aggregate_id=event.aggregate_id,
                aggregate_version=event.aggregate_version,
                correlation_id=event.correlation_id,
                processed_at=utc_now(),
            )
            .on_conflict_do_nothing(index_elements=["event_id"])
            .returning(ProcessedEventModel.event_id)
        )
        res = await session.execute(stmt)
        return res.scalar_one_or_none() is not None

    async def handle_event(self, event: EventEnvelope[BaseEventPayload]) -> bool:
        """Process a single EventEnvelope; returns True if applied, False if duplicate."""
        async with self._session_factory() as session:
            claimed = await self._claim_event(session, event)
            if not claimed:
                await session.rollback()
                CONSUMED_IAM_EVENTS_TOTAL.labels(
                    event_type=event.event_type.value, outcome="duplicate"
                ).inc()
                return False

            await self._dispatch(session, event)
            await session.commit()
            CONSUMED_IAM_EVENTS_TOTAL.labels(
                event_type=event.event_type.value, outcome="applied"
            ).inc()
            return True

    async def _dispatch(
        self, session: AsyncSession, event: EventEnvelope[BaseEventPayload]
    ) -> None:
        et = event.event_type
        payload = event.payload

        if et == IamEventType.USER_CREATED and isinstance(payload, UserCreatedPayload):
            await self._handle_user_created(session, event, payload)
        elif et == IamEventType.USER_UPDATED and isinstance(payload, UserUpdatedPayload):
            await self._handle_user_updated(session, event, payload)
        elif et == IamEventType.USER_VERIFIED and isinstance(payload, UserVerifiedPayload):
            await self._handle_user_verified(session, event, payload)
        elif et == IamEventType.USER_SUSPENDED and isinstance(payload, UserSuspendedPayload):
            await self._handle_user_suspended(session, event, payload)
        elif et == IamEventType.USER_REACTIVATED and isinstance(payload, UserReactivatedPayload):
            await self._handle_user_reactivated(session, event, payload)
        elif et == IamEventType.USER_DELETED and isinstance(payload, UserDeletedPayload):
            await self._handle_user_deleted(session, event, payload)
        elif et == IamEventType.USER_MERGED and isinstance(payload, UserMergedPayload):
            await self._handle_user_merged(session, event, payload)
        elif et == IamEventType.CREDENTIALS_CHANGED and isinstance(
            payload, CredentialsChangedPayload
        ):
            await self._handle_credentials_changed(session, event, payload)
        elif et in {
            IamEventType.ORGANIZATION_CREATED,
            IamEventType.ORGANIZATION_UPDATED,
            IamEventType.ORGANIZATION_SUSPENDED,
        } and isinstance(payload, OrganizationLifecyclePayload):
            await self._handle_org_lifecycle(session, event, payload)
        elif et in {
            IamEventType.ORGANIZATION_MEMBER_ADDED,
            IamEventType.ORGANIZATION_MEMBER_REMOVED,
        } and isinstance(payload, OrganizationMemberPayload):
            await self._handle_org_member(session, event, payload)
        elif et in {IamEventType.ROLE_ASSIGNED, IamEventType.ROLE_REVOKED} and isinstance(
            payload, RoleMembershipPayload
        ):
            await self._handle_role_membership(session, event, payload)
        elif et == IamEventType.PERMISSION_UPDATED and isinstance(
            payload, PermissionUpdatedPayload
        ):
            await self._handle_permission_updated(session, payload)
        else:
            logger.debug("Ignoring unhandled IAM event type %s", et.value)

    async def _get_or_stub_user(
        self, session: AsyncSession, user_id_str: str
    ) -> UserProfileModel | None:
        uid = _parse_uuid_safe(user_id_str)
        if uid is None:
            return None
        row = (
            await session.execute(
                select(UserProfileModel).where(UserProfileModel.global_user_id == uid)
            )
        ).scalar_one_or_none()
        if row is not None:
            return row
        stub = UserProfileModel(
            global_user_id=uid,
            status="active",
            profile_version=1,
            last_iam_event_version=0,
        )
        session.add(stub)
        await session.flush()
        return stub

    async def _handle_user_created(
        self,
        session: AsyncSession,
        event: EventEnvelope[BaseEventPayload],
        payload: UserCreatedPayload,
    ) -> None:
        user = await self._get_or_stub_user(session, payload.user_id)
        if user is None:
            return
        kc_id = _parse_uuid_safe(payload.keycloak_id)
        if kc_id is not None and user.keycloak_user_id is None:
            user.keycloak_user_id = kc_id
        if payload.username and not user.username:
            user.username = payload.username
        if payload.email_verified:
            user.email_verified = True
        if payload.roles and not user.realm_roles:
            user.realm_roles = sorted(set(payload.roles))
        # Out-of-order protection: only apply initial status if no newer lifecycle event won
        if event.aggregate_version >= user.last_iam_event_version:
            user.status = payload.status
            user.last_iam_event_version = event.aggregate_version

    async def _handle_user_updated(
        self,
        session: AsyncSession,
        event: EventEnvelope[BaseEventPayload],
        payload: UserUpdatedPayload,
    ) -> None:
        user = await self._get_or_stub_user(session, payload.user_id)
        if user is None:
            return
        if (
            payload.status
            and event.aggregate_version >= user.last_iam_event_version
            and user.status not in {"deleted", "merged"}
        ):
            user.status = payload.status
            user.last_iam_event_version = event.aggregate_version

    async def _handle_user_verified(
        self,
        session: AsyncSession,
        event: EventEnvelope[BaseEventPayload],
        payload: UserVerifiedPayload,
    ) -> None:
        user = await self._get_or_stub_user(session, payload.user_id)
        if user is None:
            return
        channel = payload.verification_channel.lower()
        if channel == "email":
            user.email_verified = True
        elif channel == "phone":
            user.phone_verified = True
        elif channel == "mfa":
            user.mfa_enabled = True

        factors = list(user.verified_factors or [])
        if channel not in factors:
            factors.append(channel)
            user.verified_factors = factors
        user.verified_at = event.timestamp
        if (
            user.status == "pending_verification"
            and event.aggregate_version >= user.last_iam_event_version
        ):
            user.status = "active"
            user.last_iam_event_version = event.aggregate_version

    async def _handle_user_suspended(
        self,
        session: AsyncSession,
        event: EventEnvelope[BaseEventPayload],
        payload: UserSuspendedPayload,
    ) -> None:
        user = await self._get_or_stub_user(session, payload.user_id)
        if user is None:
            return
        if (
            event.aggregate_version >= user.last_iam_event_version
            and user.status not in {"deleted", "merged"}
        ):
            user.status = "suspended"
            user.account_status_reason = payload.reason_code
            user.last_iam_event_version = event.aggregate_version

    async def _handle_user_reactivated(
        self,
        session: AsyncSession,
        event: EventEnvelope[BaseEventPayload],
        payload: UserReactivatedPayload,
    ) -> None:
        user = await self._get_or_stub_user(session, payload.user_id)
        if user is None:
            return
        if (
            event.aggregate_version >= user.last_iam_event_version
            and user.status not in {"deleted", "merged"}
        ):
            user.status = "active"
            user.account_status_reason = None
            user.last_iam_event_version = event.aggregate_version

    async def _handle_user_deleted(
        self,
        session: AsyncSession,
        event: EventEnvelope[BaseEventPayload],
        payload: UserDeletedPayload,
    ) -> None:
        user = await self._get_or_stub_user(session, payload.user_id)
        if user is None:
            return
        if event.aggregate_version >= user.last_iam_event_version:
            user.status = "deleted"
            user.deleted_at = user.deleted_at or event.timestamp
            user.account_status_reason = f"deleted:{payload.deletion_mode}"
            user.last_iam_event_version = event.aggregate_version
            if payload.deletion_mode == "anonymized" and user.anonymized_at is None:
                short_id = user.global_user_id.hex[:12]
                user.username = f"deleted_{short_id}"
                user.email = None
                user.email_verified = False
                user.phone_number = None
                user.phone_verified = False
                user.full_name = "Deleted User"
                user.first_name = None
                user.last_name = None
                user.display_name = "Deleted User"
                user.bio = None
                user.avatar_url = None
                user.cover_url = None
                user.country_code = None
                user.city = None
                user.website_url = None
                user.tags = []
                user.preferences = {}
                user.notification_preferences = {}
                user.privacy_preferences = {}
                user.custom_attributes = {}
                user.anonymized_at = event.timestamp

    async def _handle_user_merged(
        self,
        session: AsyncSession,
        event: EventEnvelope[BaseEventPayload],
        payload: UserMergedPayload,
    ) -> None:
        source_user = await self._get_or_stub_user(session, payload.merged_source_user_id)
        surviving_user = await self._get_or_stub_user(session, payload.surviving_user_id)
        if (
            source_user is not None
            and event.aggregate_version >= source_user.last_iam_event_version
        ):
            source_user.status = "merged"
            source_user.account_status_reason = f"merged_into:{payload.surviving_user_id}"
            source_user.last_iam_event_version = event.aggregate_version
        if surviving_user is not None:
            existing = (
                await session.execute(
                    select(ExternalIdentityMappingModel).where(
                        ExternalIdentityMappingModel.provider == "merged_user",
                        ExternalIdentityMappingModel.provider_subject
                        == payload.merged_source_user_id,
                    )
                )
            ).scalar_one_or_none()
            if existing is None:
                session.add(
                    ExternalIdentityMappingModel(
                        user_id=surviving_user.global_user_id,
                        provider="merged_user",
                        provider_subject=payload.merged_source_user_id,
                        verified=True,
                        linked_at=event.timestamp,
                    )
                )

    async def _handle_credentials_changed(
        self,
        session: AsyncSession,
        event: EventEnvelope[BaseEventPayload],
        payload: CredentialsChangedPayload,
    ) -> None:
        user = await self._get_or_stub_user(session, payload.user_id)
        if user is None:
            return
        cred_type = payload.credential_type.lower()
        if cred_type in {"totp", "webauthn"}:
            factors = set(user.verified_factors or [])
            if payload.action in {"added", "rotated"}:
                factors.add(cred_type)
                user.mfa_enabled = True
                user.verified_at = user.verified_at or event.timestamp
            elif payload.action == "removed":
                factors.discard(cred_type)
                user.mfa_enabled = bool(factors & {"totp", "webauthn"})
            user.verified_factors = sorted(factors)

    async def _handle_org_lifecycle(
        self,
        session: AsyncSession,
        event: EventEnvelope[BaseEventPayload],
        payload: OrganizationLifecyclePayload,
    ) -> None:
        org_id = _parse_uuid_safe(payload.organization_id)
        if org_id is None:
            return
        rows = (
            (
                await session.execute(
                    select(UserOrganizationMembershipProjectionModel).where(
                        UserOrganizationMembershipProjectionModel.organization_id == org_id
                    )
                )
            )
            .scalars()
            .all()
        )
        for row in rows:
            if payload.slug:
                row.organization_slug = payload.slug
            if payload.name:
                row.organization_name = payload.name
            if event.event_type == IamEventType.ORGANIZATION_SUSPENDED and row.status == "active":
                row.status = "suspended"
            row.updated_at = utc_now()

    async def _handle_org_member(
        self,
        session: AsyncSession,
        event: EventEnvelope[BaseEventPayload],
        payload: OrganizationMemberPayload,
    ) -> None:
        uid = _parse_uuid_safe(payload.user_id)
        org_id = _parse_uuid_safe(payload.organization_id)
        if uid is None or org_id is None:
            return

        row = (
            await session.execute(
                select(UserOrganizationMembershipProjectionModel).where(
                    UserOrganizationMembershipProjectionModel.user_id == uid,
                    UserOrganizationMembershipProjectionModel.organization_id == org_id,
                )
            )
        ).scalar_one_or_none()

        is_added = event.event_type == IamEventType.ORGANIZATION_MEMBER_ADDED
        if row is not None and event.aggregate_version < row.last_event_version:
            return

        if row is None:
            row = UserOrganizationMembershipProjectionModel(
                user_id=uid,
                organization_id=org_id,
                primary_role=payload.roles[0] if payload.roles else "member",
                roles=sorted(set(payload.roles)) if is_added else [],
                status="active" if is_added else "removed",
                joined_at=event.timestamp if is_added else None,
                last_event_version=event.aggregate_version,
                last_event_at=event.timestamp,
            )
            session.add(row)
        else:
            if is_added:
                row.status = "active"
                row.roles = sorted(set(payload.roles)) if payload.roles else row.roles
                row.primary_role = payload.roles[0] if payload.roles else row.primary_role
                row.joined_at = row.joined_at or event.timestamp
            else:
                row.status = "removed"
                row.roles = []
            row.last_event_version = event.aggregate_version
            row.last_event_at = event.timestamp
            row.updated_at = utc_now()

        # Keep permissions projection synchronized with organization membership roles
        perm_row = await self._get_or_create_perm_projection(
            session, user_id=uid, organization_id=org_id, service_scope=""
        )
        if event.aggregate_version >= perm_row.last_event_version:
            perm_row.organization_roles = sorted(set(payload.roles)) if is_added else []
            perm_row.last_event_version = event.aggregate_version
            perm_row.last_event_at = event.timestamp
            perm_row.updated_at = utc_now()

    async def _get_or_create_perm_projection(
        self,
        session: AsyncSession,
        *,
        user_id: UUID,
        organization_id: UUID | None,
        service_scope: str,
    ) -> UserPermissionsProjectionModel:
        org_key = str(organization_id) if organization_id is not None else ""
        row = (
            await session.execute(
                select(UserPermissionsProjectionModel).where(
                    UserPermissionsProjectionModel.user_id == user_id,
                    UserPermissionsProjectionModel.organization_key == org_key,
                    UserPermissionsProjectionModel.service_scope == service_scope,
                )
            )
        ).scalar_one_or_none()
        if row is not None:
            return row
        row = UserPermissionsProjectionModel(
            user_id=user_id,
            organization_id=organization_id,
            organization_key=org_key,
            service_scope=service_scope,
            last_event_version=0,
        )
        session.add(row)
        await session.flush()
        return row

    async def _handle_role_membership(
        self,
        session: AsyncSession,
        event: EventEnvelope[BaseEventPayload],
        payload: RoleMembershipPayload,
    ) -> None:
        uid = _parse_uuid_safe(payload.subject_id)
        if uid is None:
            return
        org_id = _parse_uuid_safe(payload.organization_id)
        service_scope = payload.client_id or ""
        perm_row = await self._get_or_create_perm_projection(
            session, user_id=uid, organization_id=org_id, service_scope=service_scope
        )
        if event.aggregate_version < perm_row.last_event_version:
            return

        is_assign = event.event_type == IamEventType.ROLE_ASSIGNED
        if payload.scope == "realm":
            roles = set(perm_row.realm_roles or [])
            roles.add(payload.role_name) if is_assign else roles.discard(payload.role_name)
            perm_row.realm_roles = sorted(roles)
            user = (
                await session.execute(
                    select(UserProfileModel).where(UserProfileModel.global_user_id == uid)
                )
            ).scalar_one_or_none()
            if user is not None:
                user_roles = set(user.realm_roles or [])
                user_roles.add(payload.role_name) if is_assign else user_roles.discard(
                    payload.role_name
                )
                user.realm_roles = sorted(user_roles)
        elif payload.scope == "client":
            roles = set(perm_row.client_roles or [])
            roles.add(payload.role_name) if is_assign else roles.discard(payload.role_name)
            perm_row.client_roles = sorted(roles)
        elif payload.scope == "organization":
            roles = set(perm_row.organization_roles or [])
            roles.add(payload.role_name) if is_assign else roles.discard(payload.role_name)
            perm_row.organization_roles = sorted(roles)

        perm_row.last_event_version = event.aggregate_version
        perm_row.last_event_at = event.timestamp
        perm_row.updated_at = utc_now()

    async def _handle_permission_updated(
        self,
        session: AsyncSession,
        payload: PermissionUpdatedPayload,
    ) -> None:
        affected = set(payload.affected_roles)
        rows = (await session.execute(select(UserPermissionsProjectionModel))).scalars().all()
        for row in rows:
            row_roles = (
                set(row.realm_roles or [])
                | set(row.client_roles or [])
                | set(row.organization_roles or [])
            )
            if not affected or (row_roles & affected):
                perms = set(row.effective_permissions or [])
                perms.add(payload.permission_key)
                row.effective_permissions = sorted(perms)
                row.updated_at = utc_now()


def build_user_service_consumer(
    settings: Settings,
    session_factory: async_sessionmaker[AsyncSession],
) -> RabbitMQConsumer:
    """Create configured RabbitMQConsumer bound to user-service.iam.events."""
    processor = IamEventProcessor(session_factory)
    config = RabbitMQConfig(
        url=settings.resolved_rabbitmq_url,
        queue_name=settings.rabbitmq_queue_name,
        dlq_name=f"{settings.rabbitmq_queue_name}.dlq",
        retry_queue_name=f"{settings.rabbitmq_queue_name}.retry",
        binding_keys=(
            "iam.user.#",
            "iam.role.#",
            "iam.permission.#",
            "iam.organization.#",
            "iam.group.#",
            "iam.credentials.#",
        ),
        prefetch_count=settings.rabbitmq_prefetch_count,
        max_retries=settings.rabbitmq_max_retries,
        retry_delay_ms=settings.rabbitmq_retry_delay_ms,
    )

    async def _handler(event: EventEnvelope[BaseEventPayload]) -> None:
        await processor.handle_event(event)

    return RabbitMQConsumer(
        config=config,
        handler=_handler,
        dedup_store=InMemoryDeduplicationStore(),
    )
