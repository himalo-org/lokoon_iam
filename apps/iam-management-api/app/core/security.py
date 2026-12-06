"""Authorization, tenant isolation, privilege escalation, and step-up MFA controls."""

from __future__ import annotations

import hashlib
import time
import uuid
from collections.abc import Callable
from typing import Any

from app.core.config import get_settings
from app.core.exceptions import (
    ForbiddenError,
    PrivilegeEscalationError,
    StepUpRequiredError,
    TenantIsolationError,
)
from app.models.iam import OrganizationMember, Role
from fastapi import Depends
from lokoon_auth import AuthenticatedPrincipal, require_auth
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

PLATFORM_WIDE_ADMIN_ROLES: frozenset[str] = frozenset(
    {"super_admin", "platform_admin", "security_admin", "iam_admin"}
)
PLATFORM_READ_ALL_ROLES: frozenset[str] = PLATFORM_WIDE_ADMIN_ROLES | frozenset({"auditor", "support_admin"})

ROLE_HIERARCHY_RANK: dict[str, int] = {
    "super_admin": 100,
    "platform_admin": 90,
    "security_admin": 85,
    "iam_admin": 80,
    "support_admin": 70,
    "auditor": 60,
    "developer": 40,
    "user": 10,
    "mfa_required": 5,
    "organization.owner": 80,
    "organization.admin": 70,
    "organization.manager": 55,
    "organization.finance": 45,
    "organization.editor": 40,
    "organization.staff": 30,
    "organization.member": 20,
    "organization.viewer": 10,
    "places.admin": 70,
    "places.manager": 60,
    "places.editor": 50,
    "places.moderator": 45,
    "places.owner": 40,
    "places.contributor": 25,
    "places.traveler": 10,
    "events.admin": 70,
    "events.manager": 60,
    "events.moderator": 50,
    "events.organizer": 45,
    "events.finance": 40,
    "events.checkin_staff": 30,
    "events.support": 30,
    "events.attendee": 10,
}

ROLE_PERMISSIONS_MAP: dict[str, frozenset[str]] = {
    "super_admin": frozenset({"*"}),
    "platform_admin": frozenset(
        {
            "iam:applications:read",
            "iam:applications:write",
            "iam:roles:read",
            "iam:roles:write",
            "iam:roles:assign",
            "iam:permissions:read",
            "iam:permissions:write",
            "iam:policies:read",
            "iam:policies:write",
            "iam:policies:simulate",
            "iam:access_requests:read",
            "iam:access_requests:create",
            "iam:access_requests:approve",
            "iam:organizations:read",
            "iam:organizations:write",
            "iam:organizations:members:write",
            "iam:organizations:security:write",
            "iam:groups:read",
            "iam:groups:write",
            "iam:service_accounts:read",
            "iam:service_accounts:write",
            "iam:users:read",
            "iam:users:write",
            "iam:users:suspend",
            "iam:sessions:read",
            "iam:sessions:revoke",
            "iam:migrations:read",
            "iam:migrations:write",
            "iam:privacy:read",
            "iam:privacy:write",
            "iam:reconcile:execute",
        }
    ),
    "iam_admin": frozenset(
        {
            "iam:applications:read",
            "iam:applications:write",
            "iam:applications:rotate_secret",
            "iam:roles:read",
            "iam:roles:write",
            "iam:roles:assign",
            "iam:permissions:read",
            "iam:permissions:write",
            "iam:policies:read",
            "iam:policies:write",
            "iam:policies:simulate",
            "iam:access_requests:read",
            "iam:access_requests:create",
            "iam:access_requests:approve",
            "iam:organizations:read",
            "iam:organizations:write",
            "iam:organizations:members:write",
            "iam:organizations:security:write",
            "iam:groups:read",
            "iam:groups:write",
            "iam:service_accounts:read",
            "iam:service_accounts:write",
            "iam:users:read",
            "iam:users:write",
            "iam:users:suspend",
            "iam:users:delete",
            "iam:sessions:read",
            "iam:sessions:revoke",
            "iam:migrations:read",
            "iam:migrations:write",
            "iam:privacy:read",
            "iam:privacy:write",
            "iam:reconcile:execute",
        }
    ),
    "security_admin": frozenset(
        {
            "iam:applications:read",
            "iam:applications:rotate_secret",
            "iam:roles:read",
            "iam:permissions:read",
            "iam:policies:read",
            "iam:policies:write",
            "iam:policies:simulate",
            "iam:access_requests:read",
            "iam:access_requests:approve",
            "iam:organizations:read",
            "iam:organizations:security:write",
            "iam:service_accounts:read",
            "iam:service_accounts:write",
            "iam:users:read",
            "iam:users:suspend",
            "iam:sessions:read",
            "iam:sessions:revoke",
            "iam:privacy:read",
        }
    ),
    "support_admin": frozenset(
        {
            "iam:users:read",
            "iam:users:suspend",
            "iam:sessions:read",
            "iam:sessions:revoke",
            "iam:organizations:read",
            "iam:migrations:read",
            "iam:privacy:read",
        }
    ),
    "auditor": frozenset(
        {
            "iam:applications:read",
            "iam:roles:read",
            "iam:permissions:read",
            "iam:policies:read",
            "iam:policies:simulate",
            "iam:access_requests:read",
            "iam:organizations:read",
            "iam:groups:read",
            "iam:service_accounts:read",
            "iam:users:read",
            "iam:sessions:read",
            "iam:migrations:read",
            "iam:privacy:read",
        }
    ),
    "organization.owner": frozenset(
        {
            "iam:organizations:read",
            "iam:organizations:write",
            "iam:organizations:members:write",
            "iam:organizations:security:write",
            "iam:groups:read",
            "iam:groups:write",
            "iam:roles:read",
            "iam:roles:assign",
            "iam:service_accounts:read",
            "iam:service_accounts:write",
            "iam:access_requests:read",
            "iam:access_requests:create",
            "iam:access_requests:approve",
        }
    ),
    "organization.admin": frozenset(
        {
            "iam:organizations:read",
            "iam:organizations:write",
            "iam:organizations:members:write",
            "iam:organizations:security:write",
            "iam:groups:read",
            "iam:groups:write",
            "iam:roles:read",
            "iam:roles:assign",
            "iam:service_accounts:read",
            "iam:access_requests:read",
            "iam:access_requests:create",
            "iam:access_requests:approve",
        }
    ),
    "organization.manager": frozenset(
        {
            "iam:organizations:read",
            "iam:organizations:members:write",
            "iam:groups:read",
            "iam:groups:write",
            "iam:roles:read",
            "iam:access_requests:read",
        }
    ),
    "organization.viewer": frozenset({"iam:organizations:read", "iam:groups:read", "iam:roles:read"}),
}

MFA_AMR_VALUES: frozenset[str] = frozenset({"mfa", "otp", "totp", "webauthn", "hwk", "swk", "passkey"})
MFA_ACR_VALUES: frozenset[str] = frozenset({"aal2", "mfa", "urn:keycloak:acr:mfa", "2", "silver", "gold"})


def get_caller_uuid(principal: AuthenticatedPrincipal) -> uuid.UUID:
    """Resolve a UUID identifier for the authenticated principal."""
    raw = principal.global_user_id or principal.subject
    try:
        return uuid.UUID(str(raw))
    except ValueError:
        return uuid.uuid5(uuid.NAMESPACE_OID, str(raw))


def trusted_roles(principal: AuthenticatedPrincipal) -> frozenset[str]:
    """Roles taken only from the namespace that owns them (never the flattened ``all_roles``).

    - platform roles: realm roles only (a client role named ``super_admin`` grants nothing);
    - service roles: ``<svc>.*`` only from client ``lokoon-<svc>-api``;
    - organization roles: only when the token is scoped to one org (``org_id``), because
      tenant isolation then pins every org operation to that org.
    """
    roles: set[str] = set(principal.realm_roles)
    for client, client_roles in principal.client_roles.items():
        for role in client_roles:
            prefix, dot, _ = role.partition(".")
            if dot and client == f"lokoon-{prefix}-api":
                roles.add(role)
    if principal.organization_id:
        raw_org_roles = principal.raw_claims.get("org_roles")
        roles.update(principal.organization_roles)
        if isinstance(raw_org_roles, list):
            roles.update(str(r) for r in raw_org_roles if isinstance(r, str))
    return frozenset(roles)


def get_caller_effective_permissions(principal: AuthenticatedPrincipal) -> set[str]:
    perms: set[str] = set(principal.permissions)
    for role in trusted_roles(principal):
        perms.update(ROLE_PERMISSIONS_MAP.get(role, frozenset()))
    return perms


def has_permission(principal: AuthenticatedPrincipal, permission: str) -> bool:
    perms = get_caller_effective_permissions(principal)
    if "*" in perms or permission in perms:
        return True
    prefix = permission.split(":", 1)[0]
    return f"{prefix}:*" in perms


def get_caller_max_hierarchy_level(principal: AuthenticatedPrincipal) -> int:
    roles = trusted_roles(principal)
    if not roles:
        return 0
    return max((ROLE_HIERARCHY_RANK.get(r, 10) for r in roles), default=0)


def is_platform_admin(principal: AuthenticatedPrincipal, *, read_only: bool = False) -> bool:
    allowed = PLATFORM_READ_ALL_ROLES if read_only else PLATFORM_WIDE_ADMIN_ROLES
    return bool(principal.realm_roles & allowed)


def require_iam_permissions(*permissions: str, require_all: bool = True) -> Callable[..., Any]:
    """FastAPI dependency enforcing deny-by-default granular IAM permissions."""
    auth_dep = require_auth()

    async def _dependency(
        principal: AuthenticatedPrincipal = Depends(auth_dep),
    ) -> AuthenticatedPrincipal:
        if not permissions:
            return principal
        ok = (
            all(has_permission(principal, p) for p in permissions)
            if require_all
            else any(has_permission(principal, p) for p in permissions)
        )
        if not ok:
            raise ForbiddenError(
                "Caller lacks required IAM permission(s)",
                details={"required_permissions": list(permissions)},
            )
        return principal

    return _dependency


def enforce_step_up_mfa(
    principal: AuthenticatedPrincipal,
    *,
    max_age_seconds: int | None = None,
    now_ts: float | None = None,
) -> None:
    """Enforce recent MFA authentication via amr/acr and auth_time freshness."""
    max_age = max_age_seconds if max_age_seconds is not None else get_settings().step_up_max_age_seconds
    claims = principal.raw_claims or {}

    amr_raw = claims.get("amr")
    amr_set = {str(x).lower() for x in amr_raw} if isinstance(amr_raw, list) else set()
    acr_raw = claims.get("acr")
    acr_val = str(acr_raw).lower() if isinstance(acr_raw, (str, int)) else ""

    has_mfa_evidence = bool(amr_set & MFA_AMR_VALUES) or (acr_val in MFA_ACR_VALUES)
    if not has_mfa_evidence:
        raise StepUpRequiredError(
            "Step-up MFA verification (amr/acr) is required for this sensitive operation",
            details={"required": "mfa_amr_or_acr"},
        )

    auth_time_raw = claims.get("mfa_at") or claims.get("auth_time")
    if not isinstance(auth_time_raw, (int, float)):
        raise StepUpRequiredError(
            "Step-up authentication timestamp (auth_time) is missing",
            details={"max_age_seconds": max_age},
        )

    current_ts = now_ts if now_ts is not None else time.time()
    age = current_ts - float(auth_time_raw)
    if age > max_age or age < -60:
        raise StepUpRequiredError(
            f"Step-up MFA authentication is stale (age={int(age)}s > {max_age}s)",
            details={"auth_age_seconds": int(age), "max_age_seconds": max_age},
        )


async def get_caller_accessible_org_ids(
    principal: AuthenticatedPrincipal,
    session: AsyncSession,
) -> list[uuid.UUID]:
    """Return organization UUIDs the caller belongs to via token or active DB membership."""
    org_ids: set[uuid.UUID] = set()
    if principal.organization_id:
        try:
            org_ids.add(uuid.UUID(principal.organization_id))
        except ValueError:
            pass
    caller_uuid = get_caller_uuid(principal)
    rows = (
        await session.execute(
            select(OrganizationMember.organization_id).where(
                OrganizationMember.user_id == caller_uuid,
                OrganizationMember.status == "active",
            )
        )
    ).scalars()
    org_ids.update(rows)
    return list(org_ids)


async def enforce_tenant_isolation(
    principal: AuthenticatedPrincipal,
    organization_id: uuid.UUID,
    session: AsyncSession,
    *,
    read_only: bool = False,
) -> None:
    """Ensure org-scoped callers cannot read or mutate another organization."""
    if is_platform_admin(principal, read_only=read_only):
        return

    org_id_str = str(organization_id)
    if principal.organization_id and principal.organization_id != org_id_str:
        raise TenantIsolationError(
            "Cross-tenant access denied: token is scoped to a different organization",
            details={"token_org_id": principal.organization_id, "target_org_id": org_id_str},
        )

    caller_uuid = get_caller_uuid(principal)
    stmt = select(OrganizationMember).where(
        OrganizationMember.organization_id == organization_id,
        OrganizationMember.user_id == caller_uuid,
        OrganizationMember.status == "active",
    )
    membership = (await session.execute(stmt)).scalar_one_or_none()
    if membership is None and principal.organization_id != org_id_str:
        raise TenantIsolationError(
            "Caller is not an active member of target organization",
            details={"target_org_id": org_id_str},
        )


async def enforce_org_resource_access(
    principal: AuthenticatedPrincipal,
    organization_id: uuid.UUID | None,
    session: AsyncSession,
    *,
    read_only: bool = False,
) -> None:
    """Enforce tenant isolation and forbid non-platform callers from accessing org-less resources."""
    if is_platform_admin(principal, read_only=read_only):
        if organization_id is not None:
            return
        return
    if organization_id is None:
        raise TenantIsolationError(
            "Organization-scoped callers must specify an organization_id and cannot access global resources"
        )
    await enforce_tenant_isolation(principal, organization_id, session, read_only=read_only)


async def enforce_scoped_role_assignment_boundary(
    principal: AuthenticatedPrincipal,
    role: Role,
    scope_type: str,
    scope_id: str | None,
    session: AsyncSession,
    *,
    check_escalation: bool = True,
) -> None:
    """Prevent org-scoped callers from assigning platform/application roles or crossing tenant boundaries."""
    if is_platform_admin(principal):
        if scope_type == "organization" and scope_id:
            try:
                uuid.UUID(scope_id)
            except ValueError as exc:
                raise TenantIsolationError("Organization scope_id must be a valid UUID") from exc
        if check_escalation:
            enforce_privilege_escalation_guard(principal, role)
        return

    if scope_type != "organization" or not scope_id:
        raise TenantIsolationError(
            "Organization-scoped callers may only manage assignments with scope_type='organization' and a valid scope_id"
        )
    try:
        org_uuid = uuid.UUID(scope_id)
    except ValueError as exc:
        raise TenantIsolationError("Organization scope_id must be a valid UUID") from exc

    if role.scope_type != "organization":
        raise PrivilegeEscalationError(
            f"Organization-scoped callers cannot assign {role.scope_type} role '{role.name}'"
        )
    if role.organization_id is not None and role.organization_id != org_uuid:
        raise TenantIsolationError("Role belongs to a different organization")

    await enforce_tenant_isolation(principal, org_uuid, session)
    if check_escalation:
        enforce_privilege_escalation_guard(principal, role)


def enforce_privilege_escalation_guard(
    principal: AuthenticatedPrincipal,
    target_role: Role,
    *,
    requested_permissions: list[str] | None = None,
) -> None:
    """Prevent callers from granting roles/permissions higher than their own privilege level."""
    if "super_admin" in principal.realm_roles:
        return

    if target_role.name == "super_admin":
        raise PrivilegeEscalationError("Only super_admin may grant or modify super_admin")

    caller_rank = get_caller_max_hierarchy_level(principal)
    if target_role.hierarchy_level > caller_rank:
        raise PrivilegeEscalationError(
            f"Cannot grant or mutate role '{target_role.name}' (rank {target_role.hierarchy_level}) "
            f"above caller's rank ({caller_rank})",
            details={"target_rank": target_role.hierarchy_level, "caller_rank": caller_rank},
        )

    if requested_permissions:
        for perm in requested_permissions:
            if not has_permission(principal, perm):
                raise PrivilegeEscalationError(
                    f"Cannot grant permission '{perm}' that caller does not possess",
                    details={"missing_permission": perm},
                )


def hash_secret_fingerprint(secret: str) -> tuple[str, str]:
    """Return (masked_prefix, sha256_hex) for credential metadata; never store plaintext."""
    prefix = f"{secret[:4]}***" if len(secret) >= 4 else "***"
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    return prefix, digest


def hash_invitation_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
