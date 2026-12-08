"""auth-service JWKS bridge, role mapper, and user-service gRPC lookup for Lokoon Events."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import jwt
from lokoon_auth import (
    AuthConfig,
    AuthenticatedPrincipal,
    JWTValidator,
    RevokedTokenBloomFilter,
    TokenInvalidError,
    UserServiceClient,
)

from events_adapter.config import EventsAdapterSettings
from migrations.role_mapping import map_events_roles

EVENTS_CLIENT_ID = "lokoon-events-api"

EVENTS_ROLE_PERMISSIONS: dict[str, tuple[str, ...]] = {
    "events.admin": ("events:*", "registrations:*", "payouts:*", "moderation:*"),
    "events.manager": ("events:read", "events:write", "registrations:read", "registrations:write"),
    "events.moderator": ("events:read", "moderation:read", "moderation:decide"),
    "events.organizer": ("events:read", "events:write:own", "registrations:read:own", "team:manage:own"),
    "events.finance": ("events:read", "payouts:read", "payouts:export"),
    "events.checkin_staff": ("events:read", "registrations:checkin"),
    "events.support": ("events:read", "registrations:read", "tickets:assist"),
    "events.attendee": ("events:read", "registrations:write:own", "tickets:read:own"),
}


@dataclass(frozen=True)
class EventsPrincipal:
    """Normalized identity context consumed by Lokoon Events APIs."""

    global_user_id: str | None
    idp_sub: str
    legacy_user_id: str | None
    legacy_role: str  # ATTENDEE | ORGANIZER | ADMIN
    legacy_staff_role: str | None
    email: str | None
    email_verified: bool
    organization_id: str | None
    events_roles: frozenset[str] = field(default_factory=frozenset)
    organization_roles: frozenset[str] = field(default_factory=frozenset)
    permissions: frozenset[str] = field(default_factory=frozenset)
    auth_source: str = "lokoon-iam"


def map_principal_to_events(principal: AuthenticatedPrincipal) -> EventsPrincipal:
    """Translate a validated auth-service AuthenticatedPrincipal into an EventsPrincipal."""
    events_roles = set(principal.client_roles.get(EVENTS_CLIENT_ID, ()))
    for r in principal.all_roles:
        if r.startswith("events."):
            events_roles.add(r)

    if "super_admin" in principal.realm_roles or "platform_admin" in principal.realm_roles:
        events_roles.add("events.admin")
    if not events_roles:
        events_roles.add("events.attendee")

    if "events.admin" in events_roles:
        legacy_role = "ADMIN"
    elif "events.organizer" in events_roles:
        legacy_role = "ORGANIZER"
    else:
        legacy_role = "ATTENDEE"

    legacy_staff_role: str | None = None
    if "events.manager" in events_roles:
        legacy_staff_role = "MANAGER"
    elif "events.moderator" in events_roles:
        legacy_staff_role = "MODERATOR"
    elif "events.support" in events_roles:
        legacy_staff_role = "SUPPORT"

    perms = set(principal.permissions)
    for role in events_roles:
        perms.update(EVENTS_ROLE_PERMISSIONS.get(role, ()))

    legacy_uid = (
        str(principal.raw_claims.get("legacy_events_id"))
        if principal.raw_claims.get("legacy_events_id")
        else principal.global_user_id
    )

    return EventsPrincipal(
        global_user_id=principal.global_user_id,
        idp_sub=principal.subject,
        legacy_user_id=legacy_uid,
        legacy_role=legacy_role,
        legacy_staff_role=legacy_staff_role,
        email=principal.email,
        email_verified=principal.email_verified,
        organization_id=principal.organization_id,
        events_roles=frozenset(events_roles),
        organization_roles=principal.organization_roles,
        permissions=frozenset(perms),
        auth_source="lokoon-iam",
    )


class EventsAuthBridge:
    """Verifies auth-service RS256/ES256 tokens (with optional legacy HS256 transition mode)."""

    def __init__(
        self,
        settings: EventsAdapterSettings | None = None,
        *,
        validator: JWTValidator | None = None,
        revocation_filter: RevokedTokenBloomFilter | None = None,
    ) -> None:
        self.settings = settings or EventsAdapterSettings()
        self.revocation_filter = revocation_filter or RevokedTokenBloomFilter()
        self.validator = validator or JWTValidator(
            AuthConfig(
                issuer=self.settings.auth_issuer_url,
                jwks_url=self.settings.auth_jwks_url,
                audiences=(self.settings.audience, "lokoon-events-web"),
            ),
            revocation_filter=self.revocation_filter,
        )

    async def verify_token(self, token: str) -> EventsPrincipal:
        try:
            principal = await self.validator.validate_token(token)
            return map_principal_to_events(principal)
        except Exception as idp_err:
            if self.settings.enable_legacy_hs256_transition and self.settings.legacy_hs256_secret:
                return self._verify_legacy_hs256(token, idp_err)
            raise

    def _verify_legacy_hs256(self, token: str, original_err: Exception) -> EventsPrincipal:
        try:
            header = jwt.get_unverified_header(token)
            if str(header.get("alg", "")).upper() != "HS256":
                raise TokenInvalidError("Legacy transition only accepts HS256 tokens")
            claims: dict[str, Any] = jwt.decode(
                token,
                self.settings.legacy_hs256_secret or "",
                algorithms=["HS256"],
                issuer=self.settings.legacy_hs256_issuer,
                options={"require": ["sub", "exp", "iss"]},
            )
        except Exception as exc:
            raise TokenInvalidError(
                f"Both auth-service and legacy Events HS256 verification failed: {original_err}"
            ) from exc

        legacy_role = str(claims.get("role", "ATTENDEE")).upper()
        staff_role = str(claims["staff_role"]).upper() if claims.get("staff_role") else None
        mapped = map_events_roles(role=legacy_role, staff_role=staff_role)
        events_roles = set(mapped.events_client_roles) or {"events.attendee"}
        perms: set[str] = set()
        for r in events_roles:
            perms.update(EVENTS_ROLE_PERMISSIONS.get(r, ()))
        sub = str(claims["sub"])
        return EventsPrincipal(
            global_user_id=claims.get("global_user_id") or sub,
            idp_sub=sub,
            legacy_user_id=sub,
            legacy_role=legacy_role,
            legacy_staff_role=staff_role,
            email=claims.get("email"),
            email_verified=bool(claims.get("email_verified", False)),
            organization_id=claims.get("org_id"),
            events_roles=frozenset(events_roles),
            organization_roles=frozenset(mapped.organization_roles),
            permissions=frozenset(perms),
            auth_source="legacy_hs256",
        )

    def build_user_service_client(self, bearer_token: str | None = None) -> UserServiceClient:
        return UserServiceClient(
            target=self.settings.user_service_grpc_target,
            token_provider=(lambda: bearer_token) if bearer_token else None,
        )
