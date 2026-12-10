"""RBAC roles, permissions, scoped assignments, and effective permission endpoints."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, status
from lokoon_auth import AuthenticatedPrincipal
from lokoon_events import (
    IamEventType,
    PermissionUpdatedPayload,
    RoleLifecyclePayload,
    RoleMembershipPayload,
)
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.clients.idp_admin import IdpAdminProtocol
from app.core.database import get_db
from app.core.deps import assert_expected_version, get_idp_admin
from app.core.exceptions import ConflictError, NotFoundError, ValidationError
from app.core.security import (
    ROLE_PERMISSIONS_MAP,
    enforce_org_resource_access,
    enforce_privilege_escalation_guard,
    enforce_scoped_role_assignment_boundary,
    enforce_step_up_mfa,
    get_caller_max_hierarchy_level,
    get_caller_uuid,
    require_iam_permissions,
)
from app.models.iam import Permission, Role, RolePermission, ScopedAssignment
from app.schemas.iam import (
    EffectivePermissionsResponse,
    PermissionCreate,
    PermissionResponse,
    RoleCreate,
    RolePermissionsSetRequest,
    RoleResponse,
    RoleUpdate,
    ScopedAssignmentCreate,
    ScopedAssignmentResponse,
)
from app.services import token_roles
from app.services.outbox_service import enqueue_outbox_event
from app.services.rbac_service import (
    calculate_effective_permissions,
    detect_role_cycle,
    validate_role_permissions_assignment,
)

router = APIRouter(prefix="/api/v1", tags=["rbac"])


@router.get("/roles", response_model=list[RoleResponse])
async def list_roles(
    scope_type: str | None = None,
    _principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:roles:read")),
    session: AsyncSession = Depends(get_db),
) -> list[Role]:
    stmt = select(Role).order_by(Role.hierarchy_level.desc(), Role.name.asc())
    if scope_type:
        stmt = stmt.where(Role.scope_type == scope_type)
    return list((await session.execute(stmt)).scalars())


@router.post("/roles", response_model=RoleResponse, status_code=status.HTTP_201_CREATED)
async def create_role(
    body: RoleCreate,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:roles:write")),
    session: AsyncSession = Depends(get_db),
) -> Role:
    enforce_step_up_mfa(principal)
    if body.scope_type != "organization" or body.organization_id is None:
        await enforce_org_resource_access(principal, body.organization_id, session)
    else:
        await enforce_org_resource_access(principal, body.organization_id, session)

    caller_rank = get_caller_max_hierarchy_level(principal)
    if "super_admin" not in principal.realm_roles and body.hierarchy_level > caller_rank:
        from app.core.exceptions import PrivilegeEscalationError

        raise PrivilegeEscalationError(
            f"Cannot create role with hierarchy_level {body.hierarchy_level} above caller rank {caller_rank}"
        )

    await detect_role_cycle(session, None, body.parent_id)

    role = Role(
        name=body.name,
        description=body.description,
        scope_type=body.scope_type,
        app_id=body.app_id,
        organization_id=body.organization_id,
        parent_id=body.parent_id,
        is_composite=body.is_composite,
        hierarchy_level=body.hierarchy_level,
        is_system=False,
    )
    session.add(role)
    await session.flush()

    scope_map = {"platform": "realm", "application": "client", "organization": "organization"}
    await enqueue_outbox_event(
        session,
        event_type=IamEventType.ROLE_CREATED,
        aggregate_type="role",
        aggregate_id=str(role.id),
        aggregate_version=role.version,
        payload=RoleLifecyclePayload(
            role_id=str(role.id),
            role_name=role.name,
            scope=scope_map[role.scope_type],
            client_id=str(role.app_id) if role.app_id else None,
            permissions=[],
        ),
    )
    await session.commit()
    await session.refresh(role)
    return role


@router.patch("/roles/{role_id}", response_model=RoleResponse)
async def update_role(
    role_id: uuid.UUID,
    body: RoleUpdate,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:roles:write")),
    session: AsyncSession = Depends(get_db),
) -> Role:
    enforce_step_up_mfa(principal)
    role = (await session.execute(select(Role).where(Role.id == role_id))).scalar_one_or_none()
    if role is None:
        raise NotFoundError(f"Role {role_id} not found")
    assert_expected_version(role, body.version)

    await enforce_org_resource_access(principal, role.organization_id, session)

    enforce_privilege_escalation_guard(principal, role)
    if body.hierarchy_level is not None and "super_admin" not in principal.realm_roles:
        caller_rank = get_caller_max_hierarchy_level(principal)
        if body.hierarchy_level > caller_rank:
            from app.core.exceptions import PrivilegeEscalationError

            raise PrivilegeEscalationError(
                f"Cannot raise role hierarchy_level to {body.hierarchy_level} above caller rank {caller_rank}"
            )

    if "parent_id" in body.model_fields_set:
        await detect_role_cycle(session, role.id, body.parent_id)
        role.parent_id = body.parent_id
    if body.description is not None:
        role.description = body.description
    if body.is_composite is not None:
        role.is_composite = body.is_composite
    if body.hierarchy_level is not None:
        role.hierarchy_level = body.hierarchy_level

    await session.flush()

    scope_map = {"platform": "realm", "application": "client", "organization": "organization"}
    await enqueue_outbox_event(
        session,
        event_type=IamEventType.ROLE_UPDATED,
        aggregate_type="role",
        aggregate_id=str(role.id),
        aggregate_version=role.version,
        payload=RoleLifecyclePayload(
            role_id=str(role.id),
            role_name=role.name,
            scope=scope_map[role.scope_type],
            client_id=str(role.app_id) if role.app_id else None,
            permissions=[],
        ),
    )
    await session.commit()
    await session.refresh(role)
    return role


@router.delete("/roles/{role_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_role(
    role_id: uuid.UUID,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:roles:write")),
    session: AsyncSession = Depends(get_db),
) -> None:
    enforce_step_up_mfa(principal)
    role = (await session.execute(select(Role).where(Role.id == role_id))).scalar_one_or_none()
    if role is None:
        raise NotFoundError(f"Role {role_id} not found")
    if role.is_system:
        raise ValidationError("System roles cannot be deleted")
    await enforce_org_resource_access(principal, role.organization_id, session)
    enforce_privilege_escalation_guard(principal, role)

    scope_map = {"platform": "realm", "application": "client", "organization": "organization"}
    await enqueue_outbox_event(
        session,
        event_type=IamEventType.ROLE_DELETED,
        aggregate_type="role",
        aggregate_id=str(role.id),
        aggregate_version=role.version,
        payload=RoleLifecyclePayload(
            role_id=str(role.id),
            role_name=role.name,
            scope=scope_map[role.scope_type],
            client_id=str(role.app_id) if role.app_id else None,
            permissions=[],
        ),
    )
    await session.delete(role)
    await session.commit()


@router.get("/permissions", response_model=list[PermissionResponse])
async def list_permissions(
    category: str | None = None,
    _principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:permissions:read")),
    session: AsyncSession = Depends(get_db),
) -> list[Permission]:
    stmt = select(Permission).order_by(Permission.key.asc())
    if category:
        stmt = stmt.where(Permission.category == category)
    return list((await session.execute(stmt)).scalars())


@router.post("/permissions", response_model=PermissionResponse, status_code=status.HTTP_201_CREATED)
async def create_permission(
    body: PermissionCreate,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:permissions:write")),
    session: AsyncSession = Depends(get_db),
) -> Permission:
    enforce_step_up_mfa(principal)
    existing = (await session.execute(select(Permission).where(Permission.key == body.key))).scalar_one_or_none()
    if existing is not None:
        raise ConflictError(f"Permission '{body.key}' already exists")

    perm = Permission(
        key=body.key,
        category=body.category,
        app_id=body.app_id,
        resource=body.resource,
        action=body.action,
        description=body.description,
        dependencies=body.dependencies,
        conflicts=body.conflicts,
    )
    session.add(perm)
    await session.flush()

    caller_id = get_caller_uuid(principal)
    await enqueue_outbox_event(
        session,
        event_type=IamEventType.PERMISSION_UPDATED,
        aggregate_type="permission",
        aggregate_id=str(perm.id),
        aggregate_version=perm.version,
        payload=PermissionUpdatedPayload(
            permission_key=perm.key,
            resource=perm.resource,
            action=perm.action,
            affected_roles=[],
            updated_by=str(caller_id),
        ),
    )
    await session.commit()
    await session.refresh(perm)
    return perm


@router.get("/roles/{role_id}/permissions", response_model=dict)
async def get_role_permissions(
    role_id: uuid.UUID,
    _principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:roles:read")),
    session: AsyncSession = Depends(get_db),
) -> dict:
    role = (await session.execute(select(Role).where(Role.id == role_id))).scalar_one_or_none()
    if role is None:
        raise NotFoundError(f"Role {role_id} not found")
    rows = (
        await session.execute(
            select(Permission.key, RolePermission.effect)
            .join(RolePermission, RolePermission.permission_id == Permission.id)
            .where(RolePermission.role_id == role.id)
            .order_by(Permission.key)
        )
    ).all()
    return {
        "role_id": str(role.id),
        "role_name": role.name,
        "permissions": [{"key": k, "effect": e} for k, e in rows],
        # Built-in roles also grant these from code, whatever the table holds ("*" = everything).
        "built_in": sorted(ROLE_PERMISSIONS_MAP.get(role.name, frozenset())),
    }


@router.put("/roles/{role_id}/permissions", response_model=dict)
async def set_role_permissions(
    role_id: uuid.UUID,
    body: RolePermissionsSetRequest,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:roles:write", "iam:permissions:write")),
    session: AsyncSession = Depends(get_db),
) -> dict:
    enforce_step_up_mfa(principal)
    role = (await session.execute(select(Role).where(Role.id == role_id))).scalar_one_or_none()
    if role is None:
        raise NotFoundError(f"Role {role_id} not found")
    await enforce_org_resource_access(principal, role.organization_id, session)

    keys = [entry.permission_key for entry in body.permissions]
    enforce_privilege_escalation_guard(principal, role, requested_permissions=keys)

    perms = list((await session.execute(select(Permission).where(Permission.key.in_(keys)))).scalars())
    perm_by_key = {p.key: p for p in perms}
    missing = [k for k in keys if k not in perm_by_key]
    if missing:
        raise NotFoundError(f"Permission(s) not found: {missing}")

    desired: list[tuple[Permission, str]] = [
        (perm_by_key[entry.permission_key], entry.effect) for entry in body.permissions
    ]
    await validate_role_permissions_assignment(session, role, desired)

    await session.execute(delete(RolePermission).where(RolePermission.role_id == role.id))
    for perm, effect in desired:
        session.add(RolePermission(role_id=role.id, permission_id=perm.id, effect=effect))

    caller_id = get_caller_uuid(principal)
    await session.flush()
    for perm, _ in desired:
        await enqueue_outbox_event(
            session,
            event_type=IamEventType.PERMISSION_UPDATED,
            aggregate_type="role",
            aggregate_id=str(role.id),
            aggregate_version=role.version,
            payload=PermissionUpdatedPayload(
                permission_key=perm.key,
                resource=perm.resource,
                action=perm.action,
                affected_roles=[role.name],
                updated_by=str(caller_id),
            ),
        )
    await session.commit()
    return {
        "role_id": str(role.id),
        "role_name": role.name,
        "permissions": [{"key": p.key, "effect": e} for p, e in desired],
    }


@router.post("/assignments", response_model=ScopedAssignmentResponse, status_code=status.HTTP_201_CREATED)
async def assign_role_to_user(
    body: ScopedAssignmentCreate,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:roles:assign")),
    session: AsyncSession = Depends(get_db),
    idp: IdpAdminProtocol = Depends(get_idp_admin),
) -> ScopedAssignment:
    enforce_step_up_mfa(principal)
    role = (await session.execute(select(Role).where(Role.id == body.role_id))).scalar_one_or_none()
    if role is None:
        raise NotFoundError(f"Role {body.role_id} not found")

    await enforce_scoped_role_assignment_boundary(
        principal, role, body.scope_type, body.scope_id, session, check_escalation=True
    )
    caller_id = get_caller_uuid(principal)

    assignment = ScopedAssignment(
        user_id=body.user_id,
        role_id=role.id,
        scope_type=body.scope_type,
        scope_id=body.scope_id,
        expires_at=body.expires_at,
        granted_by=caller_id,
        reason=body.reason,
    )
    session.add(assignment)
    await session.flush()
    # Into the user's tokens before this commits: if auth-service refuses, nothing is stored.
    await token_roles.grant(session, idp, body.user_id, role, body.scope_type)
    scope, client_id = await token_roles.event_scope(session, role, body.scope_type)

    await enqueue_outbox_event(
        session,
        event_type=IamEventType.ROLE_ASSIGNED,
        aggregate_type="scoped_assignment",
        aggregate_id=str(assignment.id),
        aggregate_version=assignment.version,
        payload=RoleMembershipPayload(
            role_id=str(role.id),
            role_name=role.name,
            subject_id=str(body.user_id),
            scope=scope,
            client_id=client_id,
            organization_id=body.scope_id if body.scope_type == "organization" else None,
            actor_id=str(caller_id),
        ),
    )
    await session.commit()
    await session.refresh(assignment)
    return assignment


@router.delete("/assignments/{assignment_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_role_assignment(
    assignment_id: uuid.UUID,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:roles:assign")),
    session: AsyncSession = Depends(get_db),
    idp: IdpAdminProtocol = Depends(get_idp_admin),
) -> None:
    enforce_step_up_mfa(principal)
    assignment = (
        await session.execute(select(ScopedAssignment).where(ScopedAssignment.id == assignment_id))
    ).scalar_one_or_none()
    if assignment is None:
        raise NotFoundError(f"Assignment {assignment_id} not found")

    role = (await session.execute(select(Role).where(Role.id == assignment.role_id))).scalar_one()
    await enforce_scoped_role_assignment_boundary(
        principal, role, assignment.scope_type, assignment.scope_id, session, check_escalation=True
    )

    caller_id = get_caller_uuid(principal)
    assignment.revoked_at = datetime.now(UTC)
    await session.flush()
    await token_roles.revoke(session, idp, assignment.user_id, role, assignment.scope_type)
    scope, client_id = await token_roles.event_scope(session, role, assignment.scope_type)

    await enqueue_outbox_event(
        session,
        event_type=IamEventType.ROLE_REVOKED,
        aggregate_type="scoped_assignment",
        aggregate_id=str(assignment.id),
        aggregate_version=assignment.version,
        payload=RoleMembershipPayload(
            role_id=str(role.id),
            role_name=role.name,
            subject_id=str(assignment.user_id),
            scope=scope,
            client_id=client_id,
            organization_id=assignment.scope_id if assignment.scope_type == "organization" else None,
            actor_id=str(caller_id),
        ),
    )
    await session.commit()


@router.get("/users/{user_id}/effective-permissions", response_model=EffectivePermissionsResponse)
async def get_user_effective_permissions(
    user_id: uuid.UUID,
    organization_id: uuid.UUID | None = None,
    app_id: uuid.UUID | None = None,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:roles:read")),
    session: AsyncSession = Depends(get_db),
) -> EffectivePermissionsResponse:
    await enforce_org_resource_access(principal, organization_id, session, read_only=True)

    result = await calculate_effective_permissions(
        session, user_id, organization_id=organization_id, app_id=app_id
    )
    return EffectivePermissionsResponse(
        user_id=result.user_id,
        organization_id=result.organization_id,
        app_id=result.app_id,
        roles=result.roles,
        allowed_permissions=result.allowed_permissions,
        denied_permissions=result.denied_permissions,
        effective_permissions=result.effective_permissions,
        missing_dependencies=result.missing_dependencies,
    )


@router.get("/users/{user_id}/token-roles")
async def get_user_token_roles(
    user_id: uuid.UUID,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:roles:read")),
    session: AsyncSession = Depends(get_db),
    idp: IdpAdminProtocol = Depends(get_idp_admin),
) -> dict:
    """What the user's next access token carries (auth-service's role mappings), next to the IAM
    grants above: a role granted here but missing there never reaches apps. Tokens are global,
    so platform admins only."""
    await enforce_org_resource_access(principal, None, session, read_only=True)
    return await token_roles.effective_token_roles(idp, user_id)
