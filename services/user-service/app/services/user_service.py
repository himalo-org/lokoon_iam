"""Core User Service domain logic, optimistic locking, export, deletion, and outbox writes."""

from __future__ import annotations

import hashlib
from typing import Any
from uuid import UUID, uuid4

from lokoon_auth.context import get_or_create_correlation_id
from lokoon_auth.models import AuthenticatedPrincipal
from lokoon_events.events import (
    IamEventType,
    UserCreatedPayload,
    UserDeletedPayload,
    UserUpdatedPayload,
    build_event,
)
from sqlalchemy import Select, and_, cast, func, or_, select, update
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import (
    ExternalIdentityMappingModel,
    OutboxEventModel,
    UserConsentModel,
    UserOrganizationMembershipProjectionModel,
    UserPermissionsProjectionModel,
    UserProfileModel,
    utc_now,
)
from app.schemas import (
    ConsentCreateRequest,
    ConsentRecordResponse,
    DeleteRequestPayload,
    DeleteRequestResponse,
    ExternalIdentityExport,
    OrganizationMembershipExport,
    PermissionsExport,
    PersonalDataExportResponse,
    UserCreateRequest,
    UserPreferencesResponse,
    UserPreferencesUpdateRequest,
    UserProfileResponse,
    UserProfileUpdateRequest,
)
from app.security import PiiTier, assert_no_secret_keys, scrub_secret_keys


class UserNotFoundError(LookupError):
    """Raised when a target user profile does not exist."""


class OptimisticLockError(RuntimeError):
    """Raised when profile_version does not match the current persisted version."""

    def __init__(self, expected: int, actual: int) -> None:
        super().__init__(
            f"Optimistic concurrency conflict: expected profile_version={expected}, actual={actual}"
        )
        self.expected = expected
        self.actual = actual


class ConflictError(RuntimeError):
    """Raised on uniqueness conflict (e.g., duplicate email or username)."""


class InvalidInputError(ValueError):
    """Raised on domain validation errors."""


def _parse_uuid_safe(value: str | UUID | None) -> UUID | None:
    if value is None:
        return None
    if isinstance(value, UUID):
        return value
    try:
        return UUID(str(value))
    except (ValueError, TypeError):
        return None


def _enqueue_outbox_event(
    session: AsyncSession,
    *,
    event_type: IamEventType,
    aggregate_id: str,
    aggregate_version: int,
    payload: Any,
    causation_id: str | None = None,
) -> OutboxEventModel:
    correlation_id = get_or_create_correlation_id()
    envelope = build_event(
        event_type=event_type,
        aggregate_id=aggregate_id,
        aggregate_version=max(1, aggregate_version),
        correlation_id=correlation_id,
        causation_id=causation_id,
        producer="user-service",
        payload=payload,
    )
    row = OutboxEventModel(
        id=envelope.event_id,
        event_type=envelope.event_type.value,
        aggregate_type="user",
        aggregate_id=envelope.aggregate_id,
        aggregate_version=envelope.aggregate_version,
        correlation_id=envelope.correlation_id,
        causation_id=envelope.causation_id,
        payload=envelope.payload.model_dump(mode="json"),
        status="pending",
        attempts=0,
        next_attempt_at=utc_now(),
    )
    session.add(row)
    return row


def serialize_user_profile(user: UserProfileModel, tier: PiiTier) -> UserProfileResponse:
    """Map a UserProfileModel to UserProfileResponse respecting PII minimization tier."""
    base = {
        "global_user_id": user.global_user_id,
        "keycloak_user_id": user.keycloak_user_id,
        "username": user.username,
        "display_name": user.display_name or user.full_name,
        "avatar_url": user.avatar_url,
        "status": user.status,
        "primary_organization_id": user.primary_organization_id,
        "realm_roles": list(user.realm_roles or []),
        "profile_version": user.profile_version,
    }
    if tier == PiiTier.BASIC:
        return UserProfileResponse(**base)

    base.update(
        {
            "full_name": user.full_name,
            "first_name": user.first_name,
            "last_name": user.last_name,
            "bio": user.bio,
            "cover_url": user.cover_url,
            "email": user.email,
            "email_verified": user.email_verified,
            "preferred_language": user.preferred_language,
            "timezone": user.timezone,
            "country_code": user.country_code,
            "city": user.city,
            "website_url": user.website_url,
            "mfa_enabled": user.mfa_enabled,
            "tags": list(user.tags or []),
            "preferences": scrub_secret_keys(dict(user.preferences or {})),
            "created_at": user.created_at,
            "updated_at": user.updated_at,
            "last_login_at": user.last_login_at,
        }
    )
    if tier == PiiTier.PROFILE:
        return UserProfileResponse(**base)

    base.update(
        {
            "phone_number": user.phone_number,
            "phone_verified": user.phone_verified,
            "account_status_reason": user.account_status_reason,
            "verified_factors": list(user.verified_factors or []),
            "verified_at": user.verified_at,
            "notification_preferences": scrub_secret_keys(
                dict(user.notification_preferences or {})
            ),
            "privacy_preferences": scrub_secret_keys(dict(user.privacy_preferences or {})),
            "custom_attributes": scrub_secret_keys(dict(user.custom_attributes or {})),
            "deleted_at": user.deleted_at,
        }
    )
    return UserProfileResponse(**base)


async def get_user_by_identifier(
    session: AsyncSession,
    *,
    user_id: UUID | str | None = None,
    keycloak_id: UUID | str | None = None,
    email: str | None = None,
    username: str | None = None,
) -> UserProfileModel | None:
    stmt: Select[tuple[UserProfileModel]] = select(UserProfileModel)
    if user_id is not None:
        parsed = _parse_uuid_safe(user_id)
        if parsed is None:
            return None
        stmt = stmt.where(
            or_(
                UserProfileModel.global_user_id == parsed,
                UserProfileModel.keycloak_user_id == parsed,
            )
        )
    elif keycloak_id is not None:
        parsed = _parse_uuid_safe(keycloak_id)
        if parsed is None:
            return None
        stmt = stmt.where(UserProfileModel.keycloak_user_id == parsed)
    elif email is not None:
        stmt = stmt.where(func.lower(UserProfileModel.email) == email.strip().lower())
    elif username is not None:
        stmt = stmt.where(UserProfileModel.username == username.strip())
    else:
        return None
    result = await session.execute(stmt)
    return result.scalar_one_or_none()


async def get_user_or_raise(session: AsyncSession, user_id: UUID | str) -> UserProfileModel:
    user = await get_user_by_identifier(session, user_id=user_id)
    if user is None:
        raise UserNotFoundError(f"User '{user_id}' not found")
    return user


async def get_users_by_ids(
    session: AsyncSession,
    user_ids: list[str],
    *,
    include_inactive: bool = False,
) -> tuple[list[UserProfileModel], list[str]]:
    parsed_map: dict[UUID, str] = {}
    not_found: list[str] = []
    for raw_id in user_ids:
        parsed = _parse_uuid_safe(raw_id)
        if parsed is None:
            not_found.append(raw_id)
        else:
            parsed_map[parsed] = raw_id

    if not parsed_map:
        return [], not_found

    stmt = select(UserProfileModel).where(UserProfileModel.global_user_id.in_(list(parsed_map)))
    if not include_inactive:
        stmt = stmt.where(UserProfileModel.status == "active")

    rows = list((await session.execute(stmt)).scalars().all())
    found_ids = {row.global_user_id for row in rows}
    for uid, raw in parsed_map.items():
        if uid not in found_ids:
            not_found.append(raw)
    return rows, not_found


async def get_or_provision_me(
    session: AsyncSession, principal: AuthenticatedPrincipal
) -> UserProfileModel:
    """Resolve authenticated caller's profile, auto-provisioning on first login if needed."""
    candidate_id = _parse_uuid_safe(principal.global_user_id) or _parse_uuid_safe(principal.subject)
    kc_id = _parse_uuid_safe(principal.keycloak_id) or _parse_uuid_safe(principal.subject)

    user: UserProfileModel | None = None
    if candidate_id is not None:
        user = await get_user_by_identifier(session, user_id=candidate_id)
    if user is None and kc_id is not None:
        user = await get_user_by_identifier(session, keycloak_id=kc_id)
    if user is not None:
        return user

    global_id = candidate_id or uuid4()
    claims = principal.raw_claims
    full_name = claims.get("name") if isinstance(claims.get("name"), str) else None
    first_name = claims.get("given_name") if isinstance(claims.get("given_name"), str) else None
    last_name = claims.get("family_name") if isinstance(claims.get("family_name"), str) else None
    if not full_name and (first_name or last_name):
        full_name = " ".join(p for p in (first_name, last_name) if p)

    email_norm = principal.email.strip().lower() if principal.email else None
    user = UserProfileModel(
        global_user_id=global_id,
        keycloak_user_id=kc_id,
        username=principal.username,
        full_name=full_name,
        first_name=first_name,
        last_name=last_name,
        display_name=full_name or principal.username,
        email=email_norm,
        email_verified=principal.email_verified,
        status="active",
        realm_roles=sorted(principal.realm_roles),
        primary_organization_id=_parse_uuid_safe(principal.organization_id),
        last_login_at=utc_now(),
        profile_version=1,
    )
    session.add(user)
    _enqueue_outbox_event(
        session,
        event_type=IamEventType.USER_CREATED,
        aggregate_id=str(user.global_user_id),
        aggregate_version=1,
        payload=UserCreatedPayload(
            user_id=str(user.global_user_id),
            keycloak_id=str(user.keycloak_user_id) if user.keycloak_user_id else None,
            username=user.username,
            email_verified=user.email_verified,
            status=user.status,
            roles=list(user.realm_roles or []),
        ),
    )
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise ConflictError("User with conflicting identity already exists") from exc
    await session.refresh(user)
    return user


async def create_user_profile(
    session: AsyncSession, data: UserCreateRequest
) -> UserProfileModel:
    """Create a user profile and enqueue iam.user.created in the same transaction."""
    email_norm = data.email.strip().lower() if data.email else None
    global_id = data.global_user_id or uuid4()
    user = UserProfileModel(
        global_user_id=global_id,
        keycloak_user_id=data.keycloak_user_id,
        username=data.username,
        full_name=data.full_name,
        first_name=data.first_name,
        last_name=data.last_name,
        display_name=data.display_name or data.full_name or data.username,
        bio=data.bio,
        email=email_norm,
        email_verified=data.email_verified,
        phone_number=data.phone_number,
        phone_verified=data.phone_verified,
        avatar_url=data.avatar_url,
        cover_url=data.cover_url,
        preferred_language=data.preferred_language,
        timezone=data.timezone,
        country_code=data.country_code,
        city=data.city,
        website_url=data.website_url,
        status=data.status,
        tags=list(dict.fromkeys(data.tags)),
        preferences=dict(data.preferences),
        notification_preferences=dict(data.notification_preferences),
        privacy_preferences=dict(data.privacy_preferences),
        custom_attributes=dict(data.custom_attributes),
        profile_version=1,
    )
    session.add(user)
    _enqueue_outbox_event(
        session,
        event_type=IamEventType.USER_CREATED,
        aggregate_id=str(user.global_user_id),
        aggregate_version=1,
        payload=UserCreatedPayload(
            user_id=str(user.global_user_id),
            keycloak_id=str(user.keycloak_user_id) if user.keycloak_user_id else None,
            username=user.username,
            email_verified=user.email_verified,
            status=user.status,
            roles=list(user.realm_roles or []),
        ),
    )
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise ConflictError(
            "User with conflicting email, username, or keycloak_user_id already exists"
        ) from exc
    await session.refresh(user)
    return user


async def update_user_profile(
    session: AsyncSession,
    user_id: UUID | str,
    patch: UserProfileUpdateRequest,
) -> UserProfileModel:
    """Apply partial profile update with strict optimistic locking on profile_version."""
    user = await get_user_or_raise(session, user_id)
    target_uid = user.global_user_id
    current_status = user.status
    current_version = user.profile_version
    if current_status in {"deleted", "merged"}:
        raise InvalidInputError(f"Cannot modify profile in terminal status '{current_status}'")

    updates = patch.model_dump(exclude_unset=True, exclude={"profile_version"})
    if "custom_attributes" in updates and updates["custom_attributes"] is not None:
        assert_no_secret_keys(updates["custom_attributes"])
    if "tags" in updates and updates["tags"] is not None:
        updates["tags"] = list(dict.fromkeys(updates["tags"]))

    if not updates:
        if current_version != patch.profile_version:
            raise OptimisticLockError(patch.profile_version, current_version)
        return user

    new_version = patch.profile_version + 1
    updates["profile_version"] = new_version
    updates["updated_at"] = utc_now()

    stmt = (
        update(UserProfileModel)
        .where(
            and_(
                UserProfileModel.global_user_id == target_uid,
                UserProfileModel.profile_version == patch.profile_version,
            )
        )
        .values(**updates)
        .returning(UserProfileModel.global_user_id)
    )
    try:
        res = await session.execute(stmt)
        updated_id = res.scalar_one_or_none()
        if updated_id is None:
            await session.rollback()
            fresh = await get_user_or_raise(session, target_uid)
            raise OptimisticLockError(patch.profile_version, fresh.profile_version)

        changed_fields = sorted(k for k in updates if k not in {"profile_version", "updated_at"})
        _enqueue_outbox_event(
            session,
            event_type=IamEventType.USER_UPDATED,
            aggregate_id=str(target_uid),
            aggregate_version=new_version,
            payload=UserUpdatedPayload(
                user_id=str(target_uid),
                changed_fields=changed_fields,
                status=current_status,
            ),
        )
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise ConflictError("Profile update violates uniqueness constraint") from exc

    session.expire(user)
    return await get_user_or_raise(session, target_uid)


async def update_user_preferences(
    session: AsyncSession,
    user_id: UUID | str,
    patch: UserPreferencesUpdateRequest,
) -> UserPreferencesResponse:
    """Update preferences with optimistic locking and emit iam.user.updated."""
    user = await get_user_or_raise(session, user_id)
    target_uid = user.global_user_id
    current_status = user.status
    current_version = user.profile_version
    if current_status in {"deleted", "merged"}:
        raise InvalidInputError(
            f"Cannot modify preferences in terminal status '{current_status}'"
        )

    updates: dict[str, Any] = {}
    if patch.preferred_language is not None:
        updates["preferred_language"] = patch.preferred_language
    if patch.timezone is not None:
        updates["timezone"] = patch.timezone
    if patch.preferences is not None:
        assert_no_secret_keys(patch.preferences)
        updates["preferences"] = dict(patch.preferences)
    if patch.notification_preferences is not None:
        assert_no_secret_keys(patch.notification_preferences)
        updates["notification_preferences"] = dict(patch.notification_preferences)
    if patch.privacy_preferences is not None:
        assert_no_secret_keys(patch.privacy_preferences)
        updates["privacy_preferences"] = dict(patch.privacy_preferences)

    if not updates:
        if current_version != patch.profile_version:
            raise OptimisticLockError(patch.profile_version, current_version)
        return UserPreferencesResponse(
            global_user_id=target_uid,
            profile_version=current_version,
            preferred_language=user.preferred_language,
            timezone=user.timezone,
            preferences=scrub_secret_keys(dict(user.preferences or {})),
            notification_preferences=scrub_secret_keys(dict(user.notification_preferences or {})),
            privacy_preferences=scrub_secret_keys(dict(user.privacy_preferences or {})),
            updated_at=user.updated_at,
        )

    new_version = patch.profile_version + 1
    updates["profile_version"] = new_version
    updates["updated_at"] = utc_now()

    stmt = (
        update(UserProfileModel)
        .where(
            and_(
                UserProfileModel.global_user_id == target_uid,
                UserProfileModel.profile_version == patch.profile_version,
            )
        )
        .values(**updates)
        .returning(UserProfileModel.global_user_id)
    )
    res = await session.execute(stmt)
    if res.scalar_one_or_none() is None:
        await session.rollback()
        fresh = await get_user_or_raise(session, target_uid)
        raise OptimisticLockError(patch.profile_version, fresh.profile_version)

    changed_fields = sorted(k for k in updates if k not in {"profile_version", "updated_at"})
    _enqueue_outbox_event(
        session,
        event_type=IamEventType.USER_UPDATED,
        aggregate_id=str(target_uid),
        aggregate_version=new_version,
        payload=UserUpdatedPayload(
            user_id=str(target_uid),
            changed_fields=changed_fields,
            status=current_status,
        ),
    )
    await session.commit()
    session.expire(user)
    refreshed = await get_user_or_raise(session, target_uid)
    return UserPreferencesResponse(
        global_user_id=refreshed.global_user_id,
        profile_version=refreshed.profile_version,
        preferred_language=refreshed.preferred_language,
        timezone=refreshed.timezone,
        preferences=scrub_secret_keys(dict(refreshed.preferences or {})),
        notification_preferences=scrub_secret_keys(dict(refreshed.notification_preferences or {})),
        privacy_preferences=scrub_secret_keys(dict(refreshed.privacy_preferences or {})),
        updated_at=refreshed.updated_at,
    )


async def search_users(
    session: AsyncSession,
    *,
    q: str | None = None,
    status: str | None = None,
    email_verified: bool | None = None,
    preferred_language: str | None = None,
    organization_id: UUID | None = None,
    tags: list[str] | None = None,
    page: int = 1,
    page_size: int = 20,
) -> tuple[list[UserProfileModel], int]:
    """Search user profiles with filters, tags, and pagination."""
    conditions: list[Any] = []
    if q and q.strip():
        pattern = f"%{q.strip()}%"
        conditions.append(
            or_(
                UserProfileModel.username.ilike(pattern),
                UserProfileModel.full_name.ilike(pattern),
                UserProfileModel.display_name.ilike(pattern),
                UserProfileModel.email.ilike(pattern),
            )
        )
    if status:
        conditions.append(UserProfileModel.status == status)
    if email_verified is not None:
        conditions.append(UserProfileModel.email_verified == email_verified)
    if preferred_language:
        conditions.append(UserProfileModel.preferred_language == preferred_language)
    if organization_id is not None:
        conditions.append(UserProfileModel.primary_organization_id == organization_id)
    if tags:
        required_tags = sorted({t.strip() for t in tags if t.strip()})
        if required_tags:
            conditions.append(cast(UserProfileModel.tags, JSONB).contains(required_tags))

    base_stmt = select(UserProfileModel)
    if conditions:
        base_stmt = base_stmt.where(and_(*conditions))

    count_stmt = select(func.count()).select_from(base_stmt.subquery())
    total = int((await session.execute(count_stmt)).scalar_one())

    paged_stmt = (
        base_stmt.order_by(UserProfileModel.created_at.desc(), UserProfileModel.global_user_id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    rows = list((await session.execute(paged_stmt)).scalars().all())
    return rows, total


async def record_consent(
    session: AsyncSession,
    user_id: UUID | str,
    request: ConsentCreateRequest,
    *,
    client_ip: str | None = None,
    user_agent: str | None = None,
) -> ConsentRecordResponse:
    """Append a versioned consent record for a user."""
    user = await get_user_or_raise(session, user_id)
    now = utc_now()
    ip_hash = hashlib.sha256(client_ip.encode("utf-8")).hexdigest() if client_ip else None
    consent = UserConsentModel(
        user_id=user.global_user_id,
        consent_type=request.consent_type,
        consent_version=request.consent_version,
        granted=request.granted,
        granted_at=now,
        revoked_at=None if request.granted else now,
        ip_hash=ip_hash,
        user_agent=user_agent[:512] if user_agent else None,
        source=request.source,
        created_at=now,
    )
    session.add(consent)
    await session.commit()
    await session.refresh(consent)
    return ConsentRecordResponse(
        id=consent.id,
        user_id=consent.user_id,
        consent_type=consent.consent_type,
        consent_version=consent.consent_version,
        granted=consent.granted,
        granted_at=consent.granted_at,
        revoked_at=consent.revoked_at,
        source=consent.source,
        created_at=consent.created_at,
    )


async def list_consents(
    session: AsyncSession, user_id: UUID | str
) -> list[ConsentRecordResponse]:
    user = await get_user_or_raise(session, user_id)
    stmt = (
        select(UserConsentModel)
        .where(UserConsentModel.user_id == user.global_user_id)
        .order_by(UserConsentModel.created_at.desc())
    )
    rows = (await session.execute(stmt)).scalars().all()
    return [
        ConsentRecordResponse(
            id=row.id,
            user_id=row.user_id,
            consent_type=row.consent_type,
            consent_version=row.consent_version,
            granted=row.granted,
            granted_at=row.granted_at,
            revoked_at=row.revoked_at,
            source=row.source,
            created_at=row.created_at,
        )
        for row in rows
    ]


async def export_personal_data(
    session: AsyncSession, user_id: UUID | str
) -> PersonalDataExportResponse:
    """Assemble GDPR personal data export JSON for the user (never exposing secrets)."""
    user = await get_user_or_raise(session, user_id)

    ext_rows = (
        (
            await session.execute(
                select(ExternalIdentityMappingModel).where(
                    ExternalIdentityMappingModel.user_id == user.global_user_id
                )
            )
        )
        .scalars()
        .all()
    )
    consents = await list_consents(session, user.global_user_id)
    org_rows = (
        (
            await session.execute(
                select(UserOrganizationMembershipProjectionModel).where(
                    UserOrganizationMembershipProjectionModel.user_id == user.global_user_id
                )
            )
        )
        .scalars()
        .all()
    )
    perm_rows = (
        (
            await session.execute(
                select(UserPermissionsProjectionModel).where(
                    UserPermissionsProjectionModel.user_id == user.global_user_id
                )
            )
        )
        .scalars()
        .all()
    )

    return PersonalDataExportResponse(
        exported_at=utc_now(),
        profile=serialize_user_profile(user, PiiTier.FULL),
        external_identities=[
            ExternalIdentityExport(
                provider=row.provider,
                provider_subject=row.provider_subject,
                linked_at=row.linked_at,
                verified=row.verified,
            )
            for row in ext_rows
        ],
        consents=consents,
        organization_memberships=[
            OrganizationMembershipExport(
                organization_id=row.organization_id,
                organization_slug=row.organization_slug,
                organization_name=row.organization_name,
                primary_role=row.primary_role,
                roles=list(row.roles or []),
                permissions=list(row.permissions or []),
                status=row.status,
                joined_at=row.joined_at,
            )
            for row in org_rows
        ],
        permissions=[
            PermissionsExport(
                organization_id=row.organization_id,
                service_scope=row.service_scope,
                realm_roles=list(row.realm_roles or []),
                client_roles=list(row.client_roles or []),
                organization_roles=list(row.organization_roles or []),
                effective_permissions=list(row.effective_permissions or []),
            )
            for row in perm_rows
        ],
    )


async def request_user_deletion_and_anonymize(
    session: AsyncSession,
    user_id: UUID | str,
    payload: DeleteRequestPayload,
    *,
    requested_by: str,
) -> DeleteRequestResponse:
    """Execute user deletion & PII anonymization and emit iam.user.deleted outbox event."""
    user = await get_user_or_raise(session, user_id)
    if payload.profile_version is not None and user.profile_version != payload.profile_version:
        raise OptimisticLockError(payload.profile_version, user.profile_version)

    now = utc_now()
    anonymize = payload.deletion_mode == "anonymized"
    if user.status == "deleted" and (not anonymize or user.anonymized_at is not None):
        return DeleteRequestResponse(
            global_user_id=user.global_user_id,
            status=user.status,
            deletion_mode=payload.deletion_mode,
            deletion_requested_at=user.deletion_requested_at or user.deleted_at or now,
            deleted_at=user.deleted_at or now,
            anonymized_at=user.anonymized_at,
            profile_version=user.profile_version,
        )

    new_version = user.profile_version + 1

    user.status = "deleted"
    user.account_status_reason = payload.reason or "user_delete_request"
    user.deletion_requested_at = user.deletion_requested_at or now
    user.deleted_at = user.deleted_at or now
    user.profile_version = new_version
    user.updated_at = now

    if anonymize:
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
        user.anonymized_at = now

        # Remove linked external identities and revoke active consents
        ext_rows = (
            (
                await session.execute(
                    select(ExternalIdentityMappingModel).where(
                        ExternalIdentityMappingModel.user_id == user.global_user_id
                    )
                )
            )
            .scalars()
            .all()
        )
        for ext in ext_rows:
            await session.delete(ext)

        await session.execute(
            update(UserConsentModel)
            .where(
                and_(
                    UserConsentModel.user_id == user.global_user_id,
                    UserConsentModel.granted.is_(True),
                )
            )
            .values(granted=False, revoked_at=now)
        )

    _enqueue_outbox_event(
        session,
        event_type=IamEventType.USER_DELETED,
        aggregate_id=str(user.global_user_id),
        aggregate_version=new_version,
        payload=UserDeletedPayload(
            user_id=str(user.global_user_id),
            deletion_mode=payload.deletion_mode,
            requested_by=requested_by,
        ),
    )
    await session.commit()
    await session.refresh(user)

    return DeleteRequestResponse(
        global_user_id=user.global_user_id,
        status=user.status,
        deletion_mode=payload.deletion_mode,
        deletion_requested_at=user.deletion_requested_at or now,
        deleted_at=user.deleted_at or now,
        anonymized_at=user.anonymized_at,
        profile_version=user.profile_version,
    )
