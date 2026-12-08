"""auth-service JWKS bridge, role mapper, and user-service gRPC lookup for Lokoon Places."""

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

from migrations.role_mapping import map_places_staff_roles
from places_adapter.config import PlacesAdapterSettings

PLACES_CLIENT_ID = "lokoon-places-api"

PLACES_ROLE_PERMISSIONS: dict[str, tuple[str, ...]] = {
    "places.admin": ("places:*", "moderation:*", "stewards:manage", "users:read"),
    "places.manager": ("places:read", "places:write", "moderation:read", "moderation:decide"),
    "places.editor": ("places:read", "places:write"),
    "places.moderator": ("places:read", "moderation:read", "moderation:decide"),
    "places.owner": ("places:read", "places:write:own", "places:claim"),
    "places.contributor": ("places:read", "places:propose"),
    "places.traveler": ("places:read", "saves:write:own", "rewards:read:own"),
}


@dataclass(frozen=True)
class PlacesPrincipal:
    """Normalized identity context consumed by Lokoon Places APIs."""

    global_user_id: str | None
    idp_sub: str
    legacy_actor_id: str | None
    actor_type: str  # "staff" | "visitor"
    email: str | None
    email_verified: bool
    organization_id: str | None
    places_roles: frozenset[str] = field(default_factory=frozenset)
    organization_roles: frozenset[str] = field(default_factory=frozenset)
    permissions: frozenset[str] = field(default_factory=frozenset)
    auth_source: str = "lokoon-iam"


def map_principal_to_places(
    principal: AuthenticatedPrincipal,
    *,
    legacy_actor_id: str | None = None,
) -> PlacesPrincipal:
    """Translate a validated auth-service AuthenticatedPrincipal into a PlacesPrincipal."""
    places_roles = set(principal.client_roles.get(PLACES_CLIENT_ID, ()))
    for r in principal.all_roles:
        if r.startswith("places."):
            places_roles.add(r)

    if "super_admin" in principal.realm_roles or "iam_admin" in principal.realm_roles:
        places_roles.add("places.admin")
    if not places_roles:
        places_roles.add("places.traveler")

    perms = set(principal.permissions)
    for role in places_roles:
        perms.update(PLACES_ROLE_PERMISSIONS.get(role, ()))

    actor_type = (
        "staff"
        if any(r in places_roles for r in ("places.admin", "places.manager", "places.editor", "places.moderator"))
        or bool(principal.organization_roles)
        else "visitor"
    )
    resolved_legacy_id = legacy_actor_id or (
        str(principal.raw_claims.get("legacy_places_id"))
        if principal.raw_claims.get("legacy_places_id")
        else None
    )

    return PlacesPrincipal(
        global_user_id=principal.global_user_id,
        idp_sub=principal.subject,
        legacy_actor_id=resolved_legacy_id,
        actor_type=actor_type,
        email=principal.email,
        email_verified=principal.email_verified,
        organization_id=principal.organization_id,
        places_roles=frozenset(places_roles),
        organization_roles=principal.organization_roles,
        permissions=frozenset(perms),
        auth_source="lokoon-iam",
    )


class PlacesAuthBridge:
    """Verifies auth-service RS256/ES256 tokens (with optional legacy EdDSA transition fallback)."""

    def __init__(
        self,
        settings: PlacesAdapterSettings | None = None,
        *,
        validator: JWTValidator | None = None,
        revocation_filter: RevokedTokenBloomFilter | None = None,
    ) -> None:
        self.settings = settings or PlacesAdapterSettings()
        self.revocation_filter = revocation_filter or RevokedTokenBloomFilter()
        self.validator = validator or JWTValidator(
            AuthConfig(
                issuer=self.settings.auth_issuer_url,
                jwks_url=self.settings.auth_jwks_url,
                audiences=(self.settings.audience, "lokoon-places-web"),
            ),
            revocation_filter=self.revocation_filter,
        )

    async def verify_token(self, token: str) -> PlacesPrincipal:
        try:
            principal = await self.validator.validate_token(token)
            return map_principal_to_places(principal)
        except Exception as idp_err:
            if (
                self.settings.enable_legacy_eddsa_transition
                and self.settings.legacy_eddsa_public_key_pem
            ):
                return self._verify_legacy_eddsa(token, idp_err)
            raise

    def _verify_legacy_eddsa(self, token: str, original_err: Exception) -> PlacesPrincipal:
        try:
            header = jwt.get_unverified_header(token)
            if str(header.get("alg", "")).upper() != "EDDSA":
                raise TokenInvalidError("Legacy transition only accepts EdDSA tokens")
            claims: dict[str, Any] = jwt.decode(
                token,
                self.settings.legacy_eddsa_public_key_pem or "",
                algorithms=["EdDSA"],
                issuer=self.settings.legacy_eddsa_issuer,
                options={"require": ["sub", "exp", "iss"]},
            )
        except Exception as exc:
            raise TokenInvalidError(
                f"Both auth-service and legacy Places EdDSA verification failed: {original_err}"
            ) from exc

        legacy_roles = [str(r) for r in claims.get("roles", [])]
        mapped = map_places_staff_roles(legacy_roles)
        places_roles = set(mapped.places_client_roles) or {"places.traveler"}
        perms: set[str] = set()
        for r in places_roles:
            perms.update(PLACES_ROLE_PERMISSIONS.get(r, ()))
        sub = str(claims["sub"])
        return PlacesPrincipal(
            global_user_id=claims.get("global_user_id"),
            idp_sub=sub,
            legacy_actor_id=sub,
            actor_type="visitor" if sub.startswith("vis_") else "staff",
            email=claims.get("email"),
            email_verified=bool(claims.get("email_verified", False)),
            organization_id=claims.get("org_id"),
            places_roles=frozenset(places_roles),
            organization_roles=frozenset(mapped.organization_roles),
            permissions=frozenset(perms),
            auth_source="legacy_eddsa",
        )

    def build_user_service_client(self, bearer_token: str | None = None) -> UserServiceClient:
        return UserServiceClient(
            target=self.settings.user_service_grpc_target,
            token_provider=(lambda: bearer_token) if bearer_token else None,
        )
