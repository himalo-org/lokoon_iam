"""gRPC UserServiceServicer implementing all 8+1 RPCs with auth and PII minimization."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

import grpc
import grpc.aio
from google.protobuf.timestamp_pb2 import Timestamp
from lokoon.iam.user.v1 import user_service_pb2, user_service_pb2_grpc
from lokoon_auth.grpc_sdk import get_grpc_principal
from lokoon_auth.models import AuthenticatedPrincipal
from lokoon_events.events import IamEventType, UserUpdatedPayload
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import Settings, get_settings
from app.models import (
    UserOrganizationMembershipProjectionModel,
    UserPermissionsProjectionModel,
    UserProfileModel,
    utc_now,
)
from app.security import (
    PiiTier,
    assert_no_secret_keys,
    can_read_user,
    can_search_users,
    can_write_user,
    is_self_user,
    resolve_pii_tier,
    scrub_secret_keys,
)
from app.services.user_service import (
    _enqueue_outbox_event,
    _parse_uuid_safe,
    get_user_by_identifier,
    get_users_by_ids,
)

STATUS_MAP = {
    "active": user_service_pb2.USER_STATUS_ACTIVE,
    "pending_verification": user_service_pb2.USER_STATUS_PENDING_VERIFICATION,
    "suspended": user_service_pb2.USER_STATUS_SUSPENDED,
    "locked": user_service_pb2.USER_STATUS_LOCKED,
    "disabled": user_service_pb2.USER_STATUS_DEACTIVATED,
    "deactivated": user_service_pb2.USER_STATUS_DEACTIVATED,
    "deleted": user_service_pb2.USER_STATUS_DELETED,
    "merged": user_service_pb2.USER_STATUS_MERGED,
}

MEMBERSHIP_STATUS_MAP = {
    "active": user_service_pb2.MEMBERSHIP_STATUS_ACTIVE,
    "invited": user_service_pb2.MEMBERSHIP_STATUS_INVITED,
    "suspended": user_service_pb2.MEMBERSHIP_STATUS_SUSPENDED,
    "removed": user_service_pb2.MEMBERSHIP_STATUS_REMOVED,
}

UPDATABLE_PROFILE_MASK_PATHS = frozenset(
    {
        "display_name",
        "first_name",
        "last_name",
        "bio",
        "avatar_url",
        "cover_url",
        "locale",
        "timezone",
        "country_code",
        "city",
        "website_url",
        "preferences",
    }
)


def _to_timestamp(dt: datetime | None) -> Timestamp | None:
    if dt is None:
        return None
    ts = Timestamp()
    ts.FromDatetime(dt)
    return ts


def _to_proto_user(user: UserProfileModel, tier: PiiTier) -> user_service_pb2.User:
    kwargs: dict[str, Any] = {
        "id": str(user.global_user_id),
        "keycloak_id": str(user.keycloak_user_id) if user.keycloak_user_id else "",
        "username": user.username or "",
        "display_name": user.display_name or user.full_name or "",
        "avatar_url": user.avatar_url or "",
        "status": STATUS_MAP.get(user.status, user_service_pb2.USER_STATUS_UNSPECIFIED),
        "roles": list(user.realm_roles or []),
        "primary_organization_id": (
            str(user.primary_organization_id) if user.primary_organization_id else ""
        ),
    }

    if tier in (PiiTier.PROFILE, PiiTier.FULL):
        kwargs.update(
            {
                "email": user.email or "",
                "email_verified": bool(user.email_verified),
                "first_name": user.first_name or "",
                "last_name": user.last_name or "",
                "locale": user.preferred_language or "en",
                "timezone": user.timezone or "UTC",
                "mfa_enabled": bool(user.mfa_enabled),
            }
        )
        if user.created_at:
            kwargs["created_at"] = _to_timestamp(user.created_at)
        if user.updated_at:
            kwargs["updated_at"] = _to_timestamp(user.updated_at)
        if user.last_login_at:
            kwargs["last_login_at"] = _to_timestamp(user.last_login_at)

    if tier == PiiTier.FULL:
        safe_attrs = scrub_secret_keys(dict(user.custom_attributes or {}))
        kwargs.update(
            {
                "phone_number": user.phone_number or "",
                "phone_verified": bool(user.phone_verified),
                "metadata": {str(k): str(v) for k, v in safe_attrs.items()},
            }
        )

    return user_service_pb2.User(**kwargs)


def _to_proto_profile(user: UserProfileModel, tier: PiiTier) -> user_service_pb2.UserProfile:
    kwargs: dict[str, Any] = {
        "user_id": str(user.global_user_id),
        "display_name": user.display_name or user.full_name or "",
        "avatar_url": user.avatar_url or "",
    }
    if user.updated_at:
        kwargs["updated_at"] = _to_timestamp(user.updated_at)

    if tier in (PiiTier.PROFILE, PiiTier.FULL):
        safe_prefs = scrub_secret_keys(dict(user.preferences or {}))
        kwargs.update(
            {
                "first_name": user.first_name or "",
                "last_name": user.last_name or "",
                "bio": user.bio or "",
                "cover_url": user.cover_url or "",
                "locale": user.preferred_language or "en",
                "timezone": user.timezone or "UTC",
                "country_code": user.country_code or "",
                "city": user.city or "",
                "website_url": user.website_url or "",
                "preferences": {str(k): str(v) for k, v in safe_prefs.items()},
            }
        )
    return user_service_pb2.UserProfile(**kwargs)


class UserServiceServicer(user_service_pb2_grpc.UserServiceServicer):
    """Async gRPC servicer for lokoon.iam.user.v1.UserService."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        settings: Settings | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._settings = settings or get_settings()

    async def _require_principal(self, context: grpc.aio.ServicerContext) -> AuthenticatedPrincipal:
        principal = get_grpc_principal()
        if principal is None:
            await context.abort(grpc.StatusCode.UNAUTHENTICATED, "Authentication required")
        assert principal is not None
        return principal

    async def GetUser(
        self,
        request: user_service_pb2.GetUserRequest,
        context: grpc.aio.ServicerContext,
    ) -> user_service_pb2.GetUserResponse:
        principal = await self._require_principal(context)
        which = request.WhichOneof("identifier")
        if which is None:
            await context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "One of user_id, keycloak_id, email, or username must be provided",
            )

        async with self._session_factory() as session:
            user = await get_user_by_identifier(
                session,
                user_id=request.user_id if which == "user_id" else None,
                keycloak_id=request.keycloak_id if which == "keycloak_id" else None,
                email=request.email if which == "email" else None,
                username=request.username if which == "username" else None,
            )

        if user is None:
            await context.abort(grpc.StatusCode.NOT_FOUND, "User not found")
        assert user is not None

        if not can_read_user(principal, user.global_user_id, user.keycloak_user_id):
            await context.abort(
                grpc.StatusCode.PERMISSION_DENIED,
                "Caller is not authorized to read this user",
            )

        tier = resolve_pii_tier(principal, is_self_access=is_self_user(principal, user))
        return user_service_pb2.GetUserResponse(user=_to_proto_user(user, tier))

    async def GetUsers(
        self,
        request: user_service_pb2.GetUsersRequest,
        context: grpc.aio.ServicerContext,
    ) -> user_service_pb2.GetUsersResponse:
        principal = await self._require_principal(context)
        if not can_search_users(principal):
            await context.abort(
                grpc.StatusCode.PERMISSION_DENIED,
                "Caller lacks directory read permission for batch GetUsers",
            )

        async with self._session_factory() as session:
            users, not_found = await get_users_by_ids(
                session,
                list(request.user_ids),
                include_inactive=request.include_inactive,
            )

        tier = resolve_pii_tier(principal, is_self_access=False)
        return user_service_pb2.GetUsersResponse(
            users=[_to_proto_user(u, tier) for u in users],
            not_found_ids=not_found,
        )

    async def GetUserProfile(
        self,
        request: user_service_pb2.GetUserProfileRequest,
        context: grpc.aio.ServicerContext,
    ) -> user_service_pb2.GetUserProfileResponse:
        principal = await self._require_principal(context)
        if not request.user_id:
            await context.abort(grpc.StatusCode.INVALID_ARGUMENT, "user_id is required")

        async with self._session_factory() as session:
            user = await get_user_by_identifier(session, user_id=request.user_id)

        if user is None:
            await context.abort(grpc.StatusCode.NOT_FOUND, "User not found")
        assert user is not None

        if not can_read_user(principal, user.global_user_id, user.keycloak_user_id):
            await context.abort(
                grpc.StatusCode.PERMISSION_DENIED,
                "Caller is not authorized to read this user profile",
            )

        tier = resolve_pii_tier(principal, is_self_access=is_self_user(principal, user))
        return user_service_pb2.GetUserProfileResponse(profile=_to_proto_profile(user, tier))

    async def UpdateUserProfile(
        self,
        request: user_service_pb2.UpdateUserProfileRequest,
        context: grpc.aio.ServicerContext,
    ) -> user_service_pb2.UpdateUserProfileResponse:
        principal = await self._require_principal(context)
        if not request.user_id:
            await context.abort(grpc.StatusCode.INVALID_ARGUMENT, "user_id is required")

        mask_paths = [p.strip() for p in request.update_mask.paths if p.strip()]
        if not mask_paths:
            await context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "update_mask.paths must specify at least one updatable field",
            )
        invalid_paths = [p for p in mask_paths if p not in UPDATABLE_PROFILE_MASK_PATHS]
        if invalid_paths:
            await context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                f"Unsupported or immutable update_mask paths: {', '.join(invalid_paths)}",
            )

        async with self._session_factory() as session:
            user = await get_user_by_identifier(session, user_id=request.user_id)
            if user is None:
                await context.abort(grpc.StatusCode.NOT_FOUND, "User not found")
            assert user is not None

            if not can_write_user(principal, user.global_user_id, user.keycloak_user_id):
                await context.abort(
                    grpc.StatusCode.PERMISSION_DENIED,
                    "Caller is not authorized to update this user profile",
                )

            if user.status in {"deleted", "merged"}:
                await context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    f"Cannot update profile in terminal status '{user.status}'",
                )

            incoming = request.profile
            changed_fields: list[str] = []
            for path in mask_paths:
                if path == "display_name":
                    user.display_name = incoming.display_name or None
                elif path == "first_name":
                    user.first_name = incoming.first_name or None
                elif path == "last_name":
                    user.last_name = incoming.last_name or None
                elif path == "bio":
                    user.bio = incoming.bio or None
                elif path == "avatar_url":
                    user.avatar_url = incoming.avatar_url or None
                elif path == "cover_url":
                    user.cover_url = incoming.cover_url or None
                elif path == "locale":
                    user.preferred_language = incoming.locale or "en"
                elif path == "timezone":
                    user.timezone = incoming.timezone or "UTC"
                elif path == "country_code":
                    user.country_code = incoming.country_code or None
                elif path == "city":
                    user.city = incoming.city or None
                elif path == "website_url":
                    user.website_url = incoming.website_url or None
                elif path == "preferences":
                    prefs = dict(incoming.preferences)
                    try:
                        assert_no_secret_keys(prefs)
                    except ValueError as exc:
                        await context.abort(grpc.StatusCode.INVALID_ARGUMENT, str(exc))
                    user.preferences = prefs
                changed_fields.append(path)

            if "first_name" in changed_fields or "last_name" in changed_fields:
                combined = " ".join(p for p in (user.first_name, user.last_name) if p)
                if combined:
                    user.full_name = combined

            user.profile_version += 1
            user.updated_at = utc_now()
            _enqueue_outbox_event(
                session,
                event_type=IamEventType.USER_UPDATED,
                aggregate_id=str(user.global_user_id),
                aggregate_version=user.profile_version,
                payload=UserUpdatedPayload(
                    user_id=str(user.global_user_id),
                    changed_fields=sorted(set(changed_fields)),
                    status=user.status,
                ),
            )
            await session.commit()
            await session.refresh(user)

        tier = resolve_pii_tier(principal, is_self_access=is_self_user(principal, user))
        return user_service_pb2.UpdateUserProfileResponse(profile=_to_proto_profile(user, tier))

    async def CheckUserStatus(
        self,
        request: user_service_pb2.CheckUserStatusRequest,
        context: grpc.aio.ServicerContext,
    ) -> user_service_pb2.CheckUserStatusResponse:
        principal = await self._require_principal(context)
        if not request.user_id:
            await context.abort(grpc.StatusCode.INVALID_ARGUMENT, "user_id is required")

        async with self._session_factory() as session:
            user = await get_user_by_identifier(session, user_id=request.user_id)

        if user is None:
            await context.abort(grpc.StatusCode.NOT_FOUND, "User not found")
        assert user is not None

        if not can_read_user(principal, user.global_user_id, user.keycloak_user_id):
            await context.abort(
                grpc.StatusCode.PERMISSION_DENIED,
                "Caller is not authorized to check this user status",
            )

        return user_service_pb2.CheckUserStatusResponse(
            user_id=str(user.global_user_id),
            status=STATUS_MAP.get(user.status, user_service_pb2.USER_STATUS_UNSPECIFIED),
            is_active=user.status == "active",
            is_suspended=user.status == "suspended",
            is_deleted=user.status == "deleted",
            reason=user.account_status_reason or "",
            checked_at=_to_timestamp(utc_now()),
        )

    async def GetUserVerificationStatus(
        self,
        request: user_service_pb2.GetUserVerificationStatusRequest,
        context: grpc.aio.ServicerContext,
    ) -> user_service_pb2.GetUserVerificationStatusResponse:
        principal = await self._require_principal(context)
        if not request.user_id:
            await context.abort(grpc.StatusCode.INVALID_ARGUMENT, "user_id is required")

        async with self._session_factory() as session:
            user = await get_user_by_identifier(session, user_id=request.user_id)

        if user is None:
            await context.abort(grpc.StatusCode.NOT_FOUND, "User not found")
        assert user is not None

        if not can_read_user(principal, user.global_user_id, user.keycloak_user_id):
            await context.abort(
                grpc.StatusCode.PERMISSION_DENIED,
                "Caller is not authorized to inspect this user verification status",
            )

        factors = [str(f) for f in (user.verified_factors or [])]
        if "identity" in factors:
            level = user_service_pb2.VERIFICATION_LEVEL_IDENTITY_VERIFIED
        elif user.mfa_enabled:
            level = user_service_pb2.VERIFICATION_LEVEL_MFA_ENABLED
        elif user.phone_verified:
            level = user_service_pb2.VERIFICATION_LEVEL_PHONE_VERIFIED
        elif user.email_verified:
            level = user_service_pb2.VERIFICATION_LEVEL_EMAIL_VERIFIED
        else:
            level = user_service_pb2.VERIFICATION_LEVEL_UNVERIFIED

        resp_kwargs: dict[str, Any] = {
            "user_id": str(user.global_user_id),
            "email_verified": bool(user.email_verified),
            "phone_verified": bool(user.phone_verified),
            "mfa_enabled": bool(user.mfa_enabled),
            "verification_level": level,
            "verified_factors": factors,
        }
        if user.verified_at:
            resp_kwargs["verified_at"] = _to_timestamp(user.verified_at)
        return user_service_pb2.GetUserVerificationStatusResponse(**resp_kwargs)

    async def GetUserOrganizationMemberships(
        self,
        request: user_service_pb2.GetUserOrganizationMembershipsRequest,
        context: grpc.aio.ServicerContext,
    ) -> user_service_pb2.GetUserOrganizationMembershipsResponse:
        principal = await self._require_principal(context)
        parsed_uid = _parse_uuid_safe(request.user_id)
        if parsed_uid is None:
            await context.abort(grpc.StatusCode.INVALID_ARGUMENT, "Valid UUID user_id is required")
        assert parsed_uid is not None

        async with self._session_factory() as session:
            user = await get_user_by_identifier(session, user_id=parsed_uid)
            target_uid = user.global_user_id if user is not None else parsed_uid
            if not can_read_user(
                principal, target_uid, user.keycloak_user_id if user is not None else None
            ):
                await context.abort(
                    grpc.StatusCode.PERMISSION_DENIED,
                    "Caller is not authorized to read organization memberships",
                )

            stmt = select(UserOrganizationMembershipProjectionModel).where(
                UserOrganizationMembershipProjectionModel.user_id == target_uid
            )
            if not request.include_inactive:
                stmt = stmt.where(UserOrganizationMembershipProjectionModel.status != "removed")
            stmt = stmt.order_by(UserOrganizationMembershipProjectionModel.created_at.asc())
            rows = list((await session.execute(stmt)).scalars().all())

        if user is None and not rows:
            await context.abort(grpc.StatusCode.NOT_FOUND, "User not found")

        memberships = []
        for row in rows:
            item_kwargs: dict[str, Any] = {
                "organization_id": str(row.organization_id),
                "organization_slug": row.organization_slug,
                "organization_name": row.organization_name,
                "role": row.primary_role,
                "roles": list(row.roles or []),
                "permissions": list(row.permissions or []),
                "status": MEMBERSHIP_STATUS_MAP.get(
                    row.status, user_service_pb2.MEMBERSHIP_STATUS_UNSPECIFIED
                ),
            }
            if row.joined_at:
                item_kwargs["joined_at"] = _to_timestamp(row.joined_at)
            if row.updated_at:
                item_kwargs["updated_at"] = _to_timestamp(row.updated_at)
            memberships.append(user_service_pb2.OrganizationMembership(**item_kwargs))

        return user_service_pb2.GetUserOrganizationMembershipsResponse(
            user_id=str(target_uid),
            memberships=memberships,
        )

    async def GetUserPermissions(
        self,
        request: user_service_pb2.GetUserPermissionsRequest,
        context: grpc.aio.ServicerContext,
    ) -> user_service_pb2.GetUserPermissionsResponse:
        principal = await self._require_principal(context)
        parsed_uid = _parse_uuid_safe(request.user_id)
        if parsed_uid is None:
            await context.abort(grpc.StatusCode.INVALID_ARGUMENT, "Valid UUID user_id is required")
        assert parsed_uid is not None

        org_filter: UUID | None = None
        if request.organization_id:
            org_filter = _parse_uuid_safe(request.organization_id)
            if org_filter is None:
                await context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "organization_id must be a valid UUID when provided",
                )

        async with self._session_factory() as session:
            user = await get_user_by_identifier(session, user_id=parsed_uid)
            target_uid = user.global_user_id if user is not None else parsed_uid
            if not can_read_user(
                principal, target_uid, user.keycloak_user_id if user is not None else None
            ):
                await context.abort(
                    grpc.StatusCode.PERMISSION_DENIED,
                    "Caller is not authorized to read user permissions",
                )

            perm_stmt = select(UserPermissionsProjectionModel).where(
                UserPermissionsProjectionModel.user_id == target_uid
            )
            perm_rows = list((await session.execute(perm_stmt)).scalars().all())

            org_stmt = select(UserOrganizationMembershipProjectionModel).where(
                UserOrganizationMembershipProjectionModel.user_id == target_uid,
                UserOrganizationMembershipProjectionModel.status == "active",
            )
            if org_filter is not None:
                org_stmt = org_stmt.where(
                    UserOrganizationMembershipProjectionModel.organization_id == org_filter
                )
            org_rows = list((await session.execute(org_stmt)).scalars().all())

        if user is None and not perm_rows and not org_rows:
            await context.abort(grpc.StatusCode.NOT_FOUND, "User not found")

        realm_roles: set[str] = set(user.realm_roles or []) if user is not None else set()
        client_roles: set[str] = set()
        org_roles: set[str] = set()
        effective_perms: set[str] = set()

        for row in perm_rows:
            # Global rows (organization_key == "") always contribute realm/client roles;
            # org-specific rows contribute only if matching org_filter (or no filter set).
            is_global_row = row.organization_key == ""
            matches_org = org_filter is None or row.organization_key == str(org_filter)
            matches_scope = not request.service_scope or row.service_scope in {
                "",
                request.service_scope,
            }

            if is_global_row and matches_scope:
                realm_roles.update(row.realm_roles or [])
                client_roles.update(row.client_roles or [])
                effective_perms.update(row.effective_permissions or [])
            elif matches_org and matches_scope:
                org_roles.update(row.organization_roles or [])
                client_roles.update(row.client_roles or [])
                effective_perms.update(row.effective_permissions or [])

        for m in org_rows:
            org_roles.update(m.roles or [])
            effective_perms.update(m.permissions or [])

        return user_service_pb2.GetUserPermissionsResponse(
            user_id=str(target_uid),
            realm_roles=sorted(realm_roles),
            client_roles=sorted(client_roles),
            organization_roles=sorted(org_roles),
            effective_permissions=sorted(effective_perms),
        )

    async def HealthCheck(
        self,
        request: user_service_pb2.HealthCheckRequest,
        context: grpc.aio.ServicerContext,
    ) -> user_service_pb2.HealthCheckResponse:
        status = user_service_pb2.HealthCheckResponse.SERVING_STATUS_SERVING
        try:
            async with self._session_factory() as session:
                await session.execute(text("SELECT 1"))
        except Exception:
            status = user_service_pb2.HealthCheckResponse.SERVING_STATUS_NOT_SERVING

        return user_service_pb2.HealthCheckResponse(
            status=status,
            version=self._settings.service_version,
        )
