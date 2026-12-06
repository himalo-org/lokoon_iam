"""FastAPI v1 endpoints for User Service."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from lokoon_auth.exceptions import InsufficientPermissionsError
from lokoon_auth.fastapi import require_auth
from lokoon_auth.models import AuthenticatedPrincipal
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db_session
from app.schemas import (
    ConsentCreateRequest,
    ConsentRecordResponse,
    DeleteRequestPayload,
    DeleteRequestResponse,
    PersonalDataExportResponse,
    UserCreateRequest,
    UserPreferencesResponse,
    UserPreferencesUpdateRequest,
    UserProfileResponse,
    UserProfileUpdateRequest,
    UserSearchResponse,
)
from app.security import (
    ADMIN_READ_ROLES,
    PiiTier,
    ensure_can_delete_user,
    ensure_can_provision_user,
    ensure_can_read_user,
    ensure_can_search_users,
    ensure_can_write_user,
    has_any_scope,
    is_self_user,
    resolve_pii_tier,
    scrub_secret_keys,
)
from app.services.user_service import (
    ConflictError,
    InvalidInputError,
    OptimisticLockError,
    UserNotFoundError,
    create_user_profile,
    export_personal_data,
    get_or_provision_me,
    get_user_or_raise,
    list_consents,
    record_consent,
    request_user_deletion_and_anonymize,
    search_users,
    serialize_user_profile,
    update_user_preferences,
    update_user_profile,
)

router = APIRouter(prefix="/api/v1/users", tags=["users"])

AuthPrincipal = Annotated[AuthenticatedPrincipal, Depends(require_auth())]
DbSession = Annotated[AsyncSession, Depends(get_db_session)]


def _map_domain_error(exc: Exception) -> HTTPException:
    if isinstance(exc, UserNotFoundError):
        return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    if isinstance(exc, OptimisticLockError):
        return HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "optimistic_lock_conflict",
                "message": str(exc),
                "expected_version": exc.expected,
                "actual_version": exc.actual,
            },
        )
    if isinstance(exc, ConflictError):
        return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
    if isinstance(exc, InvalidInputError):
        return HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc))
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


class PasswordScreenRequest(BaseModel):
    password: str = Field(min_length=1, max_length=256)


@router.post("/password-screen")
async def screen_password(
    body: PasswordScreenRequest,
    request: Request,
    _principal: AuthPrincipal,
) -> dict[str, bool]:
    """O(1) ScalableBloomFilter breached-password pre-screening (never logs or stores password)."""
    bp_filter = getattr(request.app.state, "breached_password_filter", None)
    if bp_filter is None:
        return {"compromised": False}
    return {"compromised": bool(bp_filter.might_be_breached(body.password))}


@router.get("/me", response_model=UserProfileResponse)
async def get_me(
    principal: AuthPrincipal,
    session: DbSession,
) -> UserProfileResponse:
    """Return the authenticated user's own profile (provisioning on first login)."""
    try:
        user = await get_or_provision_me(session, principal)
    except ConflictError as exc:
        raise _map_domain_error(exc) from exc
    return serialize_user_profile(user, PiiTier.FULL)


@router.patch("/me", response_model=UserProfileResponse)
async def patch_me(
    body: UserProfileUpdateRequest,
    principal: AuthPrincipal,
    session: DbSession,
) -> UserProfileResponse:
    """Update the authenticated user's own profile with optimistic locking."""
    try:
        me = await get_or_provision_me(session, principal)
        updated = await update_user_profile(session, me.global_user_id, body)
    except (UserNotFoundError, OptimisticLockError, ConflictError, InvalidInputError) as exc:
        raise _map_domain_error(exc) from exc
    return serialize_user_profile(updated, PiiTier.FULL)


@router.get("/me/preferences", response_model=UserPreferencesResponse)
async def get_my_preferences(
    principal: AuthPrincipal,
    session: DbSession,
) -> UserPreferencesResponse:
    """Read the authenticated user's own preferences."""
    try:
        user = await get_or_provision_me(session, principal)
    except ConflictError as exc:
        raise _map_domain_error(exc) from exc
    return UserPreferencesResponse(
        global_user_id=user.global_user_id,
        profile_version=user.profile_version,
        preferred_language=user.preferred_language,
        timezone=user.timezone,
        preferences=scrub_secret_keys(dict(user.preferences or {})),
        notification_preferences=scrub_secret_keys(dict(user.notification_preferences or {})),
        privacy_preferences=scrub_secret_keys(dict(user.privacy_preferences or {})),
        updated_at=user.updated_at,
    )


@router.patch("/me/preferences", response_model=UserPreferencesResponse)
async def patch_my_preferences(
    body: UserPreferencesUpdateRequest,
    principal: AuthPrincipal,
    session: DbSession,
) -> UserPreferencesResponse:
    """Update the authenticated user's own preferences with optimistic locking."""
    try:
        me = await get_or_provision_me(session, principal)
        return await update_user_preferences(session, me.global_user_id, body)
    except (UserNotFoundError, OptimisticLockError, ConflictError, InvalidInputError) as exc:
        raise _map_domain_error(exc) from exc


@router.get("/me/consents", response_model=list[ConsentRecordResponse])
async def list_my_consents(
    principal: AuthPrincipal,
    session: DbSession,
) -> list[ConsentRecordResponse]:
    """List privacy and consent records for the authenticated user."""
    try:
        me = await get_or_provision_me(session, principal)
    except ConflictError as exc:
        raise _map_domain_error(exc) from exc
    return await list_consents(session, me.global_user_id)


@router.post(
    "/me/consents",
    response_model=ConsentRecordResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_my_consent(
    body: ConsentCreateRequest,
    request: Request,
    principal: AuthPrincipal,
    session: DbSession,
) -> ConsentRecordResponse:
    """Record a consent decision for the authenticated user."""
    try:
        me = await get_or_provision_me(session, principal)
    except ConflictError as exc:
        raise _map_domain_error(exc) from exc
    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    return await record_consent(
        session,
        me.global_user_id,
        body,
        client_ip=client_ip,
        user_agent=user_agent,
    )


@router.get("/me/export", response_model=PersonalDataExportResponse)
async def export_my_data(
    principal: AuthPrincipal,
    session: DbSession,
) -> PersonalDataExportResponse:
    """Export all personal data held for the authenticated user."""
    try:
        me = await get_or_provision_me(session, principal)
    except ConflictError as exc:
        raise _map_domain_error(exc) from exc
    return await export_personal_data(session, me.global_user_id)


@router.post("/me/delete-request", response_model=DeleteRequestResponse)
async def delete_my_account(
    principal: AuthPrincipal,
    session: DbSession,
    body: DeleteRequestPayload | None = None,
) -> DeleteRequestResponse:
    """Delete and anonymize the authenticated user's own account."""
    payload = body or DeleteRequestPayload()
    try:
        me = await get_or_provision_me(session, principal)
        return await request_user_deletion_and_anonymize(
            session,
            me.global_user_id,
            payload,
            requested_by=principal.subject,
        )
    except (UserNotFoundError, OptimisticLockError, ConflictError) as exc:
        raise _map_domain_error(exc) from exc


@router.get("/search", response_model=UserSearchResponse)
async def search_user_profiles(
    principal: AuthPrincipal,
    session: DbSession,
    q: Annotated[str | None, Query(max_length=150)] = None,
    status_filter: Annotated[str | None, Query(alias="status")] = None,
    email_verified: Annotated[bool | None, Query()] = None,
    preferred_language: Annotated[str | None, Query()] = None,
    organization_id: Annotated[UUID | None, Query()] = None,
    tags: Annotated[list[str] | None, Query()] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 20,
) -> UserSearchResponse:
    """Search user directory (restricted to admins and authorized M2M services)."""
    ensure_can_search_users(principal)
    normalized_tags: list[str] = []
    if tags:
        for item in tags:
            normalized_tags.extend(part.strip() for part in item.split(",") if part.strip())

    rows, total = await search_users(
        session,
        q=q,
        status=status_filter,
        email_verified=email_verified,
        preferred_language=preferred_language,
        organization_id=organization_id,
        tags=normalized_tags or None,
        page=page,
        page_size=page_size,
    )
    tier = resolve_pii_tier(principal, is_self_access=False)
    return UserSearchResponse(
        items=[serialize_user_profile(row, tier) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.post("", response_model=UserProfileResponse, status_code=status.HTTP_201_CREATED)
async def create_user(
    body: UserCreateRequest,
    principal: AuthPrincipal,
    session: DbSession,
) -> UserProfileResponse:
    """Provision a user profile (admin or authorized M2M service)."""
    ensure_can_provision_user(principal)
    try:
        user = await create_user_profile(session, body)
    except (ConflictError, InvalidInputError) as exc:
        raise _map_domain_error(exc) from exc
    return serialize_user_profile(user, PiiTier.FULL)


@router.get("/{user_id}/profile", response_model=UserProfileResponse)
async def get_user_profile_endpoint(
    user_id: UUID,
    principal: AuthPrincipal,
    session: DbSession,
) -> UserProfileResponse:
    """Get a user profile with BOLA/IDOR enforcement and scope-based PII minimization."""
    try:
        user = await get_user_or_raise(session, user_id)
    except UserNotFoundError as exc:
        # Prevent cross-user enumeration for non-privileged callers when target does not exist
        ensure_can_read_user(principal, user_id)
        raise _map_domain_error(exc) from exc

    ensure_can_read_user(principal, user.global_user_id, user.keycloak_user_id)
    tier = resolve_pii_tier(principal, is_self_access=is_self_user(principal, user))
    return serialize_user_profile(user, tier)


@router.patch("/{user_id}/profile", response_model=UserProfileResponse)
async def update_user_profile_endpoint(
    user_id: UUID,
    body: UserProfileUpdateRequest,
    principal: AuthPrincipal,
    session: DbSession,
) -> UserProfileResponse:
    """Update a user profile with BOLA/IDOR enforcement and optimistic locking."""
    try:
        user = await get_user_or_raise(session, user_id)
    except UserNotFoundError as exc:
        ensure_can_write_user(principal, user_id)
        raise _map_domain_error(exc) from exc

    ensure_can_write_user(principal, user.global_user_id, user.keycloak_user_id)
    try:
        updated = await update_user_profile(session, user.global_user_id, body)
    except (UserNotFoundError, OptimisticLockError, ConflictError, InvalidInputError) as exc:
        raise _map_domain_error(exc) from exc
    tier = resolve_pii_tier(principal, is_self_access=is_self_user(principal, updated))
    return serialize_user_profile(updated, tier)


@router.get("/{user_id}/export", response_model=PersonalDataExportResponse)
async def export_user_data_endpoint(
    user_id: UUID,
    principal: AuthPrincipal,
    session: DbSession,
) -> PersonalDataExportResponse:
    """Export all personal data held for the user (GDPR portability)."""
    try:
        user = await get_user_or_raise(session, user_id)
    except UserNotFoundError as exc:
        ensure_can_read_user(principal, user_id)
        raise _map_domain_error(exc) from exc

    ensure_can_read_user(principal, user.global_user_id, user.keycloak_user_id)
    is_self = is_self_user(principal, user)
    if not is_self and not (
        principal.has_any_role(*ADMIN_READ_ROLES)
        or has_any_scope(principal, "users:read:full", "users:admin")
    ):
        raise InsufficientPermissionsError(
            "Personal data export requires self-access, admin role, or users:read:full scope"
        )
    return await export_personal_data(session, user.global_user_id)


@router.post("/{user_id}/delete-request", response_model=DeleteRequestResponse)
async def delete_user_request_endpoint(
    user_id: UUID,
    principal: AuthPrincipal,
    session: DbSession,
    body: DeleteRequestPayload | None = None,
) -> DeleteRequestResponse:
    """Delete and anonymize user data, emitting iam.user.deleted outbox event."""
    payload = body or DeleteRequestPayload()
    try:
        user = await get_user_or_raise(session, user_id)
    except UserNotFoundError as exc:
        ensure_can_delete_user(principal, user_id)
        raise _map_domain_error(exc) from exc

    ensure_can_delete_user(principal, user.global_user_id, user.keycloak_user_id)
    try:
        return await request_user_deletion_and_anonymize(
            session,
            user.global_user_id,
            payload,
            requested_by=principal.subject,
        )
    except (UserNotFoundError, OptimisticLockError) as exc:
        raise _map_domain_error(exc) from exc


@router.get("/{user_id}/consents", response_model=list[ConsentRecordResponse])
async def get_user_consents_endpoint(
    user_id: UUID,
    principal: AuthPrincipal,
    session: DbSession,
) -> list[ConsentRecordResponse]:
    """List privacy and consent records for a user."""
    try:
        user = await get_user_or_raise(session, user_id)
    except UserNotFoundError as exc:
        ensure_can_read_user(principal, user_id)
        raise _map_domain_error(exc) from exc

    ensure_can_read_user(principal, user.global_user_id, user.keycloak_user_id)
    return await list_consents(session, user.global_user_id)


@router.post(
    "/{user_id}/consents",
    response_model=ConsentRecordResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_user_consent_endpoint(
    user_id: UUID,
    body: ConsentCreateRequest,
    request: Request,
    principal: AuthPrincipal,
    session: DbSession,
) -> ConsentRecordResponse:
    """Record a versioned privacy or marketing consent decision."""
    try:
        user = await get_user_or_raise(session, user_id)
    except UserNotFoundError as exc:
        ensure_can_write_user(principal, user_id)
        raise _map_domain_error(exc) from exc

    ensure_can_write_user(principal, user.global_user_id, user.keycloak_user_id)
    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    return await record_consent(
        session,
        user.global_user_id,
        body,
        client_ip=client_ip,
        user_agent=user_agent,
    )


@router.get("/{user_id}/preferences", response_model=UserPreferencesResponse)
async def get_user_preferences_endpoint(
    user_id: UUID,
    principal: AuthPrincipal,
    session: DbSession,
) -> UserPreferencesResponse:
    """Read user preferences, notification preferences, and privacy preferences."""
    try:
        user = await get_user_or_raise(session, user_id)
    except UserNotFoundError as exc:
        ensure_can_read_user(principal, user_id)
        raise _map_domain_error(exc) from exc

    ensure_can_read_user(principal, user.global_user_id, user.keycloak_user_id)
    return UserPreferencesResponse(
        global_user_id=user.global_user_id,
        profile_version=user.profile_version,
        preferred_language=user.preferred_language,
        timezone=user.timezone,
        preferences=scrub_secret_keys(dict(user.preferences or {})),
        notification_preferences=scrub_secret_keys(dict(user.notification_preferences or {})),
        privacy_preferences=scrub_secret_keys(dict(user.privacy_preferences or {})),
        updated_at=user.updated_at,
    )


@router.patch("/{user_id}/preferences", response_model=UserPreferencesResponse)
async def update_user_preferences_endpoint(
    user_id: UUID,
    body: UserPreferencesUpdateRequest,
    principal: AuthPrincipal,
    session: DbSession,
) -> UserPreferencesResponse:
    """Update user preferences with optimistic locking."""
    try:
        user = await get_user_or_raise(session, user_id)
    except UserNotFoundError as exc:
        ensure_can_write_user(principal, user_id)
        raise _map_domain_error(exc) from exc

    ensure_can_write_user(principal, user.global_user_id, user.keycloak_user_id)
    try:
        return await update_user_preferences(session, user.global_user_id, body)
    except (UserNotFoundError, OptimisticLockError, InvalidInputError) as exc:
        raise _map_domain_error(exc) from exc
