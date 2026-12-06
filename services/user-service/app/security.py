"""Security helpers: BOLA/IDOR guards, PII minimization, and secret scrubbing."""

from __future__ import annotations

from enum import StrEnum
from typing import Any
from uuid import UUID

from lokoon_auth.exceptions import InsufficientPermissionsError
from lokoon_auth.models import AuthenticatedPrincipal
from lokoon_events.events import FORBIDDEN_PAYLOAD_KEYS

from app.models import UserProfileModel

EXTRA_FORBIDDEN_KEYS = frozenset(
    {
        "hashed_password",
        "mfa_secret",
        "otp_secret",
        "session_token",
        "backup_codes",
    }
)
ALL_FORBIDDEN_SECRET_KEYS = FORBIDDEN_PAYLOAD_KEYS | EXTRA_FORBIDDEN_KEYS

ADMIN_READ_ROLES = frozenset(
    {
        "super_admin",
        "platform_admin",
        "security_admin",
        "iam_admin",
        "support_admin",
        "auditor",
    }
)
ADMIN_WRITE_ROLES = frozenset(
    {
        "super_admin",
        "platform_admin",
        "security_admin",
        "iam_admin",
    }
)
ADMIN_DELETE_ROLES = frozenset(
    {
        "super_admin",
        "platform_admin",
        "iam_admin",
    }
)

TRUSTED_SERVICE_CLIENTS = frozenset(
    {
        "lokoon-places-api",
        "lokoon-events-api",
        "lokoon-user-service",
        "lokoon-iam-management-api",
        "lokoon-notification-service",
        "lokoon-audit-service",
    }
)
PUBLIC_USER_CLIENTS = frozenset(
    {
        "lokoon-places-web",
        "lokoon-events-web",
        "lokoon-mobile",
        "lokoon-account-portal",
        "lokoon-admin-web",
    }
)

READ_SCOPES = frozenset(
    {
        "users:read",
        "users:read:basic",
        "users:read:profile",
        "users:read:contact",
        "users:read:full",
        "users:admin",
    }
)
GRANULAR_SERVICE_READ_SCOPES = frozenset(
    {
        "users:read:basic",
        "users:read:profile",
        "users:read:contact",
        "users:read:full",
        "users:admin",
    }
)
WRITE_SCOPES = frozenset({"users:write", "users:admin"})


class PiiTier(StrEnum):
    """Caller data-minimization tier for user identity and profile responses."""

    BASIC = "basic"
    PROFILE = "profile"
    FULL = "full"


def assert_no_secret_keys(data: Any, path: str = "") -> None:
    """Reject any dictionary containing forbidden credential or secret keys."""
    if isinstance(data, dict):
        for key, value in data.items():
            key_lower = str(key).lower()
            current_path = f"{path}.{key}" if path else str(key)
            if key_lower in ALL_FORBIDDEN_SECRET_KEYS:
                raise ValueError(f"Sensitive field '{current_path}' is forbidden in User Service")
            assert_no_secret_keys(value, current_path)
    elif isinstance(data, list):
        for idx, item in enumerate(data):
            assert_no_secret_keys(item, f"{path}[{idx}]")


def scrub_secret_keys(data: Any) -> Any:
    """Recursively strip any forbidden credential/secret keys on read (defense-in-depth)."""
    if isinstance(data, dict):
        return {
            k: scrub_secret_keys(v)
            for k, v in data.items()
            if str(k).lower() not in ALL_FORBIDDEN_SECRET_KEYS
        }
    if isinstance(data, list):
        return [scrub_secret_keys(item) for item in data]
    return data


def has_any_scope(principal: AuthenticatedPrincipal, *scopes: str) -> bool:
    return any(principal.has_scope(s) for s in scopes)


def is_service_caller(principal: AuthenticatedPrincipal) -> bool:
    """Return True when the token represents an M2M service account rather than an end-user."""
    if principal.client_id in PUBLIC_USER_CLIENTS:
        return False
    if principal.client_id in TRUSTED_SERVICE_CLIENTS:
        return True
    if principal.subject.startswith("service-account-"):
        return True
    if principal.raw_claims.get("grant_type") == "client_credentials":
        return True
    if principal.has_any_role("service", "api_client"):
        return True
    return False


def is_self_principal(
    principal: AuthenticatedPrincipal,
    target_user_id: UUID | str,
    target_keycloak_id: UUID | str | None = None,
) -> bool:
    """Return True if the authenticated principal is the owner of the target user record."""
    target_str = str(target_user_id)
    candidates = {
        c for c in (principal.global_user_id, principal.keycloak_id, principal.subject) if c
    }
    if target_str in candidates:
        return True
    if target_keycloak_id is not None and str(target_keycloak_id) in candidates:
        return True
    return False


def is_self_user(principal: AuthenticatedPrincipal, user: UserProfileModel) -> bool:
    return is_self_principal(principal, user.global_user_id, user.keycloak_user_id)


def can_read_user(
    principal: AuthenticatedPrincipal,
    target_user_id: UUID | str,
    target_keycloak_id: UUID | str | None = None,
) -> bool:
    if is_self_principal(principal, target_user_id, target_keycloak_id):
        return True
    if principal.has_any_role(*ADMIN_READ_ROLES):
        return True
    if is_service_caller(principal) and has_any_scope(principal, *READ_SCOPES):
        return True
    return False


def can_write_user(
    principal: AuthenticatedPrincipal,
    target_user_id: UUID | str,
    target_keycloak_id: UUID | str | None = None,
) -> bool:
    if is_self_principal(principal, target_user_id, target_keycloak_id):
        return True
    if principal.has_any_role(*ADMIN_WRITE_ROLES):
        return True
    if is_service_caller(principal) and has_any_scope(principal, *WRITE_SCOPES):
        return True
    return False


def can_delete_user(
    principal: AuthenticatedPrincipal,
    target_user_id: UUID | str,
    target_keycloak_id: UUID | str | None = None,
) -> bool:
    if is_self_principal(principal, target_user_id, target_keycloak_id):
        return True
    if principal.has_any_role(*ADMIN_DELETE_ROLES):
        return True
    if is_service_caller(principal) and principal.has_scope("users:admin"):
        return True
    return False


def can_search_users(principal: AuthenticatedPrincipal) -> bool:
    if principal.has_any_role(*ADMIN_READ_ROLES):
        return True
    if is_service_caller(principal) and has_any_scope(principal, *READ_SCOPES):
        return True
    return False


def can_provision_user(principal: AuthenticatedPrincipal) -> bool:
    if principal.has_any_role(*ADMIN_WRITE_ROLES):
        return True
    if is_service_caller(principal) and has_any_scope(principal, *WRITE_SCOPES):
        return True
    return False


def ensure_can_read_user(
    principal: AuthenticatedPrincipal,
    target_user_id: UUID | str,
    target_keycloak_id: UUID | str | None = None,
) -> None:
    if not can_read_user(principal, target_user_id, target_keycloak_id):
        raise InsufficientPermissionsError(
            "Caller is not authorized to read this user profile",
            details={"target_user_id": str(target_user_id)},
        )


def ensure_can_write_user(
    principal: AuthenticatedPrincipal,
    target_user_id: UUID | str,
    target_keycloak_id: UUID | str | None = None,
) -> None:
    if not can_write_user(principal, target_user_id, target_keycloak_id):
        raise InsufficientPermissionsError(
            "Caller is not authorized to modify this user profile",
            details={"target_user_id": str(target_user_id)},
        )


def ensure_can_delete_user(
    principal: AuthenticatedPrincipal,
    target_user_id: UUID | str,
    target_keycloak_id: UUID | str | None = None,
) -> None:
    if not can_delete_user(principal, target_user_id, target_keycloak_id):
        raise InsufficientPermissionsError(
            "Caller is not authorized to delete this user",
            details={"target_user_id": str(target_user_id)},
        )


def ensure_can_search_users(principal: AuthenticatedPrincipal) -> None:
    if not can_search_users(principal):
        raise InsufficientPermissionsError("Caller is not authorized to search users")


def ensure_can_provision_user(principal: AuthenticatedPrincipal) -> None:
    if not can_provision_user(principal):
        raise InsufficientPermissionsError("Caller is not authorized to provision users")


def resolve_pii_tier(principal: AuthenticatedPrincipal, *, is_self_access: bool) -> PiiTier:
    """Determine maximum PII visibility tier permitted for the caller."""
    if is_self_access:
        return PiiTier.FULL
    if principal.has_any_role(*ADMIN_READ_ROLES):
        return PiiTier.FULL
    if has_any_scope(
        principal, "users:read:full", "users:read:contact", "users:admin", "users:read"
    ):
        return PiiTier.FULL
    if principal.has_scope("users:read:profile"):
        return PiiTier.PROFILE
    return PiiTier.BASIC
