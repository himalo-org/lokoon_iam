"""Strict JWT access-token validator with algorithm allowlist and claim extraction."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any

import jwt
from jwt import InvalidTokenError

from lokoon_auth.bloom import RevokedTokenBloomFilter, revocation_keys
from lokoon_auth.exceptions import (
    InvalidAlgorithmError,
    InvalidAudienceError,
    InvalidIssuerError,
    InvalidSignatureError,
    InvalidTokenTypeError,
    TokenExpiredError,
    TokenInvalidError,
    TokenMissingError,
    TokenNotYetValidError,
)
from lokoon_auth.jwks import JWKSCache
from lokoon_auth.models import AuthConfig, AuthenticatedPrincipal


class JWTValidator:
    """Validates OIDC/auth-service access tokens against JWKS with strict security checks."""

    def __init__(
        self,
        config: AuthConfig,
        jwks_cache: JWKSCache | None = None,
        revocation_filter: RevokedTokenBloomFilter | None = None,
        extra_check: Callable[[AuthenticatedPrincipal], None] | None = None,
    ) -> None:
        """``extra_check`` runs after all standard checks; raise an ``AuthError`` subclass
        (e.g. ``TokenInvalidError`` or ``InsufficientPermissionsError``) to reject the token.
        Use it for tenant pinning, required MFA (``principal.raw_claims["acr"]``) and the like."""
        self.config = config
        self.extra_check = extra_check
        self.jwks_cache = jwks_cache or JWKSCache(
            config.jwks_url,
            ttl_seconds=config.jwks_cache_ttl_seconds,
            min_refresh_interval_seconds=config.jwks_min_refresh_interval_seconds,
            timeout_seconds=config.jwks_timeout_seconds,
        )
        self.revocation_filter = revocation_filter

    def _inspect_header(self, token: str) -> tuple[str, str | None]:
        if not token or not isinstance(token, str):
            raise TokenMissingError("Bearer token is missing")
        try:
            header = jwt.get_unverified_header(token)
        except InvalidTokenError as exc:
            raise TokenInvalidError(f"Malformed JWT header: {exc}") from exc

        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in self.config.allowed_algorithms:
            raise InvalidAlgorithmError(
                f"JWT algorithm '{alg}' is not in allowlist {self.config.allowed_algorithms}"
            )

        header_typ = header.get("typ")
        if (
            self.config.reject_id_tokens
            and isinstance(header_typ, str)
            and header_typ.lower() in {"id+jwt", "id"}
        ):
            raise InvalidTokenTypeError("ID tokens cannot be used as API access tokens")

        kid = header.get("kid")
        if kid is not None and not isinstance(kid, str):
            raise TokenInvalidError("JWT 'kid' header must be a string")
        return alg, kid

    def _decode_and_verify(self, token: str, signing_key: Any, alg: str) -> dict[str, Any]:
        try:
            claims = jwt.decode(
                token,
                key=signing_key.key,
                algorithms=[alg],
                audience=list(self.config.audiences),
                issuer=self.config.issuer,
                leeway=self.config.leeway_seconds,
                options={
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iat": True,
                    "verify_aud": True,
                    "verify_iss": True,
                    "require": ["exp", "iss", "sub"] if self.config.require_sub else ["exp", "iss"],
                },
            )
        except jwt.ExpiredSignatureError as exc:
            raise TokenExpiredError("JWT has expired") from exc
        except jwt.ImmatureSignatureError as exc:
            raise TokenNotYetValidError("JWT is not yet valid (nbf/iat in future)") from exc
        except jwt.InvalidIssuerError as exc:
            raise InvalidIssuerError("JWT issuer does not match trusted issuer") from exc
        except jwt.InvalidAudienceError as exc:
            raise InvalidAudienceError("JWT audience is not authorized for this service") from exc
        except jwt.InvalidSignatureError as exc:
            raise InvalidSignatureError("JWT signature verification failed") from exc
        except jwt.MissingRequiredClaimError as exc:
            raise TokenInvalidError(f"JWT missing required claim: {exc}") from exc
        except InvalidTokenError as exc:
            raise TokenInvalidError(f"JWT validation failed: {exc}") from exc

        self._validate_token_type(claims)
        return claims

    def _validate_token_type(self, claims: dict[str, Any]) -> None:
        typ_claim = claims.get("typ")
        if self.config.reject_id_tokens:
            if isinstance(typ_claim, str) and typ_claim.lower() in {"id", "id+jwt"}:
                raise InvalidTokenTypeError("ID tokens are rejected as API access tokens")
            if "at_hash" in claims or ("nonce" in claims and "scope" not in claims and "scp" not in claims):
                raise InvalidTokenTypeError("OIDC ID token characteristics detected; access token required")

        if typ_claim is not None:
            allowed_lower = {t.lower() for t in self.config.allowed_token_types}
            if not isinstance(typ_claim, str) or typ_claim.lower() not in allowed_lower:
                raise InvalidTokenTypeError(f"Token type '{typ_claim}' is not accepted")

    def _build_principal(self, claims: dict[str, Any]) -> AuthenticatedPrincipal:
        sub = str(claims.get("sub", ""))
        if self.config.require_sub and not sub:
            raise TokenInvalidError("JWT 'sub' claim must be non-empty")

        raw_aud = claims.get("aud", [])
        if isinstance(raw_aud, str):
            audiences = (raw_aud,)
        elif isinstance(raw_aud, list):
            audiences = tuple(str(a) for a in raw_aud)
        else:
            audiences = ()

        scopes = _extract_scopes(claims)
        realm_roles = _extract_realm_roles(claims)
        client_roles = _extract_client_roles(claims)
        org_id, org_roles = _extract_organization(claims)
        permissions = _extract_permissions(claims)

        merged_roles: set[str] = set(realm_roles)
        for roles_set in client_roles.values():
            merged_roles.update(roles_set)
        merged_roles.update(org_roles)

        exp_ts = claims.get("exp")
        iat_ts = claims.get("iat")

        return AuthenticatedPrincipal(
            subject=sub,
            issuer=str(claims.get("iss", "")),
            audiences=audiences,
            token_type=claims.get("typ"),
            global_user_id=_opt_str(claims.get("global_user_id")) or sub,
            idp_id=_opt_str(claims.get("idp_id")) or sub,
            username=_opt_str(claims.get("preferred_username")) or _opt_str(claims.get("username")),
            email=_opt_str(claims.get("email")),
            email_verified=bool(claims.get("email_verified", False)),
            client_id=_opt_str(claims.get("azp")) or _opt_str(claims.get("client_id")),
            scopes=scopes,
            realm_roles=realm_roles,
            client_roles=client_roles,
            all_roles=frozenset(merged_roles),
            permissions=permissions,
            organization_id=org_id,
            organization_roles=org_roles,
            jti=_opt_str(claims.get("jti")),
            issued_at=datetime.fromtimestamp(iat_ts, tz=UTC) if isinstance(iat_ts, (int, float)) else None,
            expires_at=datetime.fromtimestamp(exp_ts, tz=UTC) if isinstance(exp_ts, (int, float)) else None,
            raw_claims=dict(claims),
        )

    async def validate_token(self, token: str) -> AuthenticatedPrincipal:
        alg, kid = self._inspect_header(token)
        signing_key = await self.jwks_cache.get_signing_key(kid)
        claims = self._decode_and_verify(token, signing_key, alg)
        principal = self._build_principal(claims)
        if self.revocation_filter is not None:
            iat = _iat(claims)
            for key, by_time in revocation_keys(claims):
                if await self.revocation_filter.is_revoked(key, iat if by_time else None):
                    raise TokenInvalidError("JWT has been revoked")
        if self.extra_check is not None:
            self.extra_check(principal)
        return principal

    def validate_token_sync(self, token: str) -> AuthenticatedPrincipal:
        alg, kid = self._inspect_header(token)
        signing_key = self.jwks_cache.get_signing_key_sync(kid)
        claims = self._decode_and_verify(token, signing_key, alg)
        principal = self._build_principal(claims)
        if self.revocation_filter is not None:
            iat = _iat(claims)
            for key, by_time in revocation_keys(claims):
                if self.revocation_filter.is_revoked_sync(key, iat if by_time else None):
                    raise TokenInvalidError("JWT has been revoked")
        if self.extra_check is not None:
            self.extra_check(principal)
        return principal


class MultiIssuerJWTValidator:
    """Routes tokens by exact registered issuer to that issuer's own JWKS/audience JWTValidator."""

    def __init__(
        self,
        configs: Sequence[AuthConfig] = (),
        *,
        validators: Sequence[JWTValidator] = (),
        revocation_filter: RevokedTokenBloomFilter | None = None,
    ) -> None:
        self._validators: dict[str, JWTValidator] = {}
        for cfg in configs:
            self._validators[cfg.issuer] = JWTValidator(cfg, revocation_filter=revocation_filter)
        for v in validators:
            self._validators[v.config.issuer] = v
        if not self._validators:
            raise ValueError("MultiIssuerJWTValidator requires at least one AuthConfig or JWTValidator")

    @property
    def issuers(self) -> tuple[str, ...]:
        return tuple(self._validators.keys())

    def _select_validator(self, token: str) -> JWTValidator:
        if not token or not isinstance(token, str):
            raise TokenMissingError("Bearer token is missing")
        try:
            unverified = jwt.decode(
                token,
                options={"verify_signature": False, "verify_exp": False, "verify_aud": False},
            )
        except InvalidTokenError as exc:
            raise TokenInvalidError(f"Malformed JWT payload: {exc}") from exc
        iss = unverified.get("iss")
        if not isinstance(iss, str) or iss not in self._validators:
            raise InvalidIssuerError(f"Untrusted JWT issuer '{iss}'")
        return self._validators[iss]

    async def validate_token(self, token: str) -> AuthenticatedPrincipal:
        return await self._select_validator(token).validate_token(token)

    def validate_token_sync(self, token: str) -> AuthenticatedPrincipal:
        return self._select_validator(token).validate_token_sync(token)


def _iat(claims: dict[str, Any]) -> float | None:
    iat = claims.get("iat")
    return float(iat) if isinstance(iat, (int, float)) else None


def _opt_str(value: Any) -> str | None:
    return str(value) if isinstance(value, str) and value else None


def _extract_scopes(claims: dict[str, Any]) -> frozenset[str]:
    raw_scope = claims.get("scope") or claims.get("scp")
    if isinstance(raw_scope, str):
        return frozenset(s for s in raw_scope.split() if s)
    if isinstance(raw_scope, list):
        return frozenset(str(s) for s in raw_scope if s)
    return frozenset()


def _extract_realm_roles(claims: dict[str, Any]) -> frozenset[str]:
    realm_access = claims.get("realm_access")
    if isinstance(realm_access, dict) and isinstance(realm_access.get("roles"), list):
        return frozenset(str(r) for r in realm_access["roles"] if isinstance(r, str))
    roles_claim = claims.get("roles")
    if isinstance(roles_claim, list):
        return frozenset(str(r) for r in roles_claim if isinstance(r, str))
    return frozenset()


def _extract_client_roles(claims: dict[str, Any]) -> dict[str, frozenset[str]]:
    resource_access = claims.get("resource_access")
    result: dict[str, frozenset[str]] = {}
    if isinstance(resource_access, dict):
        for client_name, entry in resource_access.items():
            if isinstance(entry, dict) and isinstance(entry.get("roles"), list):
                result[str(client_name)] = frozenset(
                    str(r) for r in entry["roles"] if isinstance(r, str)
                )
    return result


def _extract_permissions(claims: dict[str, Any]) -> frozenset[str]:
    perms = claims.get("permissions")
    if isinstance(perms, list):
        return frozenset(str(p) for p in perms if isinstance(p, str))
    return frozenset()


def _extract_organization(claims: dict[str, Any]) -> tuple[str | None, frozenset[str]]:
    org_id = _opt_str(claims.get("organization_id")) or _opt_str(claims.get("org_id"))
    org_roles: set[str] = set()
    raw_org_roles = claims.get("organization_roles")
    if isinstance(raw_org_roles, list):
        org_roles.update(str(r) for r in raw_org_roles if isinstance(r, str))
    orgs = claims.get("organizations")
    if isinstance(orgs, dict) and org_id is None and orgs:
        first_org = next(iter(orgs.keys()))
        org_id = str(first_org)
        entry = orgs.get(first_org)
        if isinstance(entry, dict) and isinstance(entry.get("roles"), list):
            org_roles.update(str(r) for r in entry["roles"] if isinstance(r, str))
    return org_id, frozenset(org_roles)
