"""Core configuration and principal models for Lokoon Auth SDK."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class AuthConfig:
    """Strict JWT/JWKS validation configuration."""

    issuer: str
    jwks_url: str
    audiences: tuple[str, ...] | list[str]
    allowed_algorithms: tuple[str, ...] = ("RS256", "ES256")
    leeway_seconds: int = 30
    jwks_cache_ttl_seconds: int = 300
    jwks_min_refresh_interval_seconds: int = 10
    jwks_timeout_seconds: float = 5.0
    reject_id_tokens: bool = True
    allowed_token_types: tuple[str, ...] = ("Bearer", "at+jwt", "JWT")
    require_sub: bool = True

    def __post_init__(self) -> None:
        if not self.issuer:
            raise ValueError("AuthConfig.issuer must not be empty")
        if not self.jwks_url:
            raise ValueError("AuthConfig.jwks_url must not be empty")
        if not self.audiences:
            raise ValueError("AuthConfig.audiences must contain at least one audience")
        forbidden = {"none", "hs256", "hs384", "hs512"}
        for alg in self.allowed_algorithms:
            if alg.lower() in forbidden:
                raise ValueError(f"Insecure algorithm '{alg}' is forbidden in allowed_algorithms")

    @classmethod
    def for_realm(
        cls,
        *,
        base_url: str,
        realm: str,
        audiences: tuple[str, ...] | list[str],
        **kwargs: Any,
    ) -> AuthConfig:
        """Build an AuthConfig bound strictly to a specific auth-service realm (shared 'lokoon' or isolated)."""
        base = base_url.rstrip("/")
        clean_realm = realm.strip("/")
        if not base or not clean_realm:
            raise ValueError("base_url and realm must be non-empty")
        issuer = f"{base}/realms/{clean_realm}"
        jwks_url = f"{issuer}/protocol/openid-connect/certs"
        return cls(issuer=issuer, jwks_url=jwks_url, audiences=audiences, **kwargs)

    @classmethod
    async def discover(
        cls,
        issuer: str,
        audiences: tuple[str, ...] | list[str],
        *,
        http_client: Any = None,
        **kwargs: Any,
    ) -> AuthConfig:
        """Build an AuthConfig from the issuer's OIDC discovery document (uses its ``jwks_uri``).

        The document must name the same issuer (OIDC Discovery 4.3), else InvalidIssuerError.
        """
        import httpx

        from lokoon_auth.exceptions import InvalidIssuerError, JWKSFetchError

        issuer = issuer.rstrip("/")
        url = f"{issuer}/.well-known/openid-configuration"
        try:
            if http_client is not None:
                resp = await http_client.get(url)
            else:
                async with httpx.AsyncClient(timeout=5.0) as c:
                    resp = await c.get(url)
            resp.raise_for_status()
            doc = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise JWKSFetchError(f"OIDC discovery failed: {exc}") from exc
        if str(doc.get("issuer", "")).rstrip("/") != issuer or not doc.get("jwks_uri"):
            raise InvalidIssuerError("Discovery document does not match the issuer")
        return cls(issuer=issuer, jwks_url=doc["jwks_uri"], audiences=audiences, **kwargs)


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Normalized authenticated identity extracted from a validated access token."""

    subject: str
    issuer: str
    audiences: tuple[str, ...]
    token_type: str | None = None
    global_user_id: str | None = None
    idp_id: str | None = None
    username: str | None = None
    email: str | None = None
    email_verified: bool = False
    client_id: str | None = None
    scopes: frozenset[str] = field(default_factory=frozenset)
    realm_roles: frozenset[str] = field(default_factory=frozenset)
    client_roles: dict[str, frozenset[str]] = field(default_factory=dict)
    all_roles: frozenset[str] = field(default_factory=frozenset)
    permissions: frozenset[str] = field(default_factory=frozenset)
    organization_id: str | None = None
    organization_roles: frozenset[str] = field(default_factory=frozenset)
    jti: str | None = None
    issued_at: datetime | None = None
    expires_at: datetime | None = None
    raw_claims: dict[str, Any] = field(default_factory=dict)

    def has_role(self, role: str, client_id: str | None = None) -> bool:
        if client_id is not None:
            return role in self.client_roles.get(client_id, frozenset())
        # Without client_id only realm/org roles count: a client role that happens to be named
        # "super_admin" in some other client must not satisfy a platform-role check.
        return role in self.realm_roles or role in self.organization_roles

    def has_any_role(self, *roles: str, client_id: str | None = None) -> bool:
        return any(self.has_role(r, client_id=client_id) for r in roles)

    def has_all_roles(self, *roles: str, client_id: str | None = None) -> bool:
        return all(self.has_role(r, client_id=client_id) for r in roles)

    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions

    def has_any_permission(self, *permissions: str) -> bool:
        return any(p in self.permissions for p in permissions)

    def has_all_permissions(self, *permissions: str) -> bool:
        return all(p in self.permissions for p in permissions)

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes

    def has_all_scopes(self, *scopes: str) -> bool:
        return all(s in self.scopes for s in scopes)
