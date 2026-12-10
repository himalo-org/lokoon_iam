"""Groups, nested hierarchy, members, and group-role assignment endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, status
from lokoon_auth import AuthenticatedPrincipal
from lokoon_events import GroupMemberPayload, IamEventType, RoleMembershipPayload
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.clients.idp_admin import IdpAdminProtocol
from app.core.database import get_db
from app.core.deps import assert_expected_version, get_idp_admin
from app.core.exceptions import ConflictError, NotFoundError, TenantIsolationError
from app.core.security import (
    enforce_org_resource_access,
    enforce_scoped_role_assignment_boundary,
    enforce_step_up_mfa,
    enforce_tenant_isolation,
    get_caller_accessible_org_ids,
    get_caller_uuid,
    is_platform_admin,
    require_iam_permissions,
)
from app.models.iam import Group, GroupMember, GroupRole, Role
from app.schemas.iam import (
    GroupCreate,
    GroupMemberAdd,
    GroupResponse,
    GroupRoleAssign,
    GroupUpdate,
)
from app.services import token_roles
from app.services.outbox_service import enqueue_outbox_event
from app.services.rbac_service import detect_group_cycle

router = APIRouter(prefix="/api/v1/groups", tags=["groups"])


@router.get("", response_model=list[GroupResponse])
async def list_groups(
    organization_id: uuid.UUID | None = None,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:groups:read")),
    session: AsyncSession = Depends(get_db),
) -> list[Group]:
    stmt = select(Group).order_by(Group.name.asc())
    if organization_id is not None:
        await enforce_tenant_isolation(principal, organization_id, session, read_only=True)
        stmt = stmt.where(Group.organization_id == organization_id)
    elif not is_platform_admin(principal, read_only=True):
        org_ids = await get_caller_accessible_org_ids(principal, session)
        if not org_ids:
            return []
        stmt = stmt.where(Group.organization_id.in_(org_ids))
    return list((await session.execute(stmt)).scalars())


@router.post("", response_model=GroupResponse, status_code=status.HTTP_201_CREATED)
async def create_group(
    body: GroupCreate,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:groups:write")),
    session: AsyncSession = Depends(get_db),
) -> Group:
    await enforce_org_resource_access(principal, body.organization_id, session)

    await detect_group_cycle(session, None, body.parent_group_id)
    group = Group(**body.model_dump())
    session.add(group)
    await session.commit()
    await session.refresh(group)
    return group


@router.patch("/{group_id}", response_model=GroupResponse)
async def update_group(
    group_id: uuid.UUID,
    body: GroupUpdate,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:groups:write")),
    session: AsyncSession = Depends(get_db),
) -> Group:
    group = (await session.execute(select(Group).where(Group.id == group_id))).scalar_one_or_none()
    if group is None:
        raise NotFoundError(f"Group {group_id} not found")
    assert_expected_version(group, body.version)

    await enforce_org_resource_access(principal, group.organization_id, session)

    if "parent_group_id" in body.model_fields_set:
        await detect_group_cycle(session, group.id, body.parent_group_id)
        group.parent_group_id = body.parent_group_id
    if body.name is not None:
        group.name = body.name
    if body.description is not None:
        group.description = body.description

    await session.commit()
    await session.refresh(group)
    return group


@router.post("/{group_id}/members", status_code=status.HTTP_201_CREATED)
async def add_group_member(
    group_id: uuid.UUID,
    body: GroupMemberAdd,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:groups:write")),
    session: AsyncSession = Depends(get_db),
    idp: IdpAdminProtocol = Depends(get_idp_admin),
) -> dict:
    group = (await session.execute(select(Group).where(Group.id == group_id))).scalar_one_or_none()
    if group is None:
        raise NotFoundError(f"Group {group_id} not found")
    await enforce_org_resource_access(principal, group.organization_id, session)

    existing = (
        await session.execute(
            select(GroupMember).where(GroupMember.group_id == group_id, GroupMember.user_id == body.user_id)
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise ConflictError("User is already a member of this group")

    caller_id = get_caller_uuid(principal)
    session.add(GroupMember(group_id=group.id, user_id=body.user_id, added_by=caller_id))
    await session.flush()
    # The group's roles reach the new member's tokens (auth-service has no groups).
    for role, scope_type in await _group_roles(session, group.id):
        await token_roles.grant(session, idp, body.user_id, role, scope_type)
    await enqueue_outbox_event(
        session,
        event_type=IamEventType.GROUP_MEMBER_ADDED,
        aggregate_type="group",
        aggregate_id=str(group.id),
        aggregate_version=group.version,
        payload=GroupMemberPayload(
            group_id=str(group.id),
            group_name=group.name,
            user_id=str(body.user_id),
            actor_id=str(caller_id),
        ),
    )
    await session.commit()
    return {"group_id": str(group.id), "user_id": str(body.user_id), "status": "added"}


@router.delete("/{group_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_group_member(
    group_id: uuid.UUID,
    user_id: uuid.UUID,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:groups:write")),
    session: AsyncSession = Depends(get_db),
    idp: IdpAdminProtocol = Depends(get_idp_admin),
) -> None:
    group = (await session.execute(select(Group).where(Group.id == group_id))).scalar_one_or_none()
    if group is None:
        raise NotFoundError(f"Group {group_id} not found")
    await enforce_org_resource_access(principal, group.organization_id, session)

    gm = (
        await session.execute(
            select(GroupMember).where(GroupMember.group_id == group_id, GroupMember.user_id == user_id)
        )
    ).scalar_one_or_none()
    if gm is None:
        raise NotFoundError("Group membership not found")

    caller_id = get_caller_uuid(principal)
    await session.delete(gm)
    await session.flush()
    for role, scope_type in await _group_roles(session, group.id):
        await token_roles.revoke(session, idp, user_id, role, scope_type)
    await enqueue_outbox_event(
        session,
        event_type=IamEventType.GROUP_MEMBER_REMOVED,
        aggregate_type="group",
        aggregate_id=str(group.id),
        aggregate_version=group.version,
        payload=GroupMemberPayload(
            group_id=str(group.id),
            group_name=group.name,
            user_id=str(user_id),
            actor_id=str(caller_id),
        ),
    )
    await session.commit()


@router.post("/{group_id}/roles", status_code=status.HTTP_201_CREATED)
async def assign_role_to_group(
    group_id: uuid.UUID,
    body: GroupRoleAssign,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:groups:write", "iam:roles:assign")),
    session: AsyncSession = Depends(get_db),
    idp: IdpAdminProtocol = Depends(get_idp_admin),
) -> dict:
    enforce_step_up_mfa(principal)
    group = (await session.execute(select(Group).where(Group.id == group_id))).scalar_one_or_none()
    if group is None:
        raise NotFoundError(f"Group {group_id} not found")
    await enforce_org_resource_access(principal, group.organization_id, session)

    role = (await session.execute(select(Role).where(Role.id == body.role_id))).scalar_one_or_none()
    if role is None:
        raise NotFoundError(f"Role {body.role_id} not found")
    await enforce_scoped_role_assignment_boundary(
        principal, role, body.scope_type, body.scope_id, session, check_escalation=True
    )
    if (
        group.organization_id is not None
        and body.scope_type == "organization"
        and body.scope_id
        and str(group.organization_id) != body.scope_id
    ):
        raise TenantIsolationError("Group organization_id does not match role scope_id")

    session.add(
        GroupRole(
            group_id=group.id,
            role_id=role.id,
            scope_type=body.scope_type,
            scope_id=body.scope_id,
            granted_by=get_caller_uuid(principal),
        )
    )
    await session.flush()
    await _fan_out(session, idp, principal, group, role, body.scope_type, assign=True)
    await session.commit()
    return {"group_id": str(group.id), "role_id": str(role.id), "role_name": role.name}


@router.delete("/{group_id}/roles/{role_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_role_from_group(
    group_id: uuid.UUID,
    role_id: uuid.UUID,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:groups:write", "iam:roles:assign")),
    session: AsyncSession = Depends(get_db),
    idp: IdpAdminProtocol = Depends(get_idp_admin),
) -> None:
    enforce_step_up_mfa(principal)
    group = (await session.execute(select(Group).where(Group.id == group_id))).scalar_one_or_none()
    if group is None:
        raise NotFoundError(f"Group {group_id} not found")
    await enforce_org_resource_access(principal, group.organization_id, session)
    grants = list(
        (
            await session.execute(
                select(GroupRole).where(GroupRole.group_id == group_id, GroupRole.role_id == role_id)
            )
        ).scalars()
    )
    if not grants:
        raise NotFoundError("Group role not found")
    role = (await session.execute(select(Role).where(Role.id == role_id))).scalar_one()
    for g in grants:
        await enforce_scoped_role_assignment_boundary(
            principal, role, g.scope_type, g.scope_id, session, check_escalation=True
        )
        await session.delete(g)
    await session.flush()
    for g in grants:
        await _fan_out(session, idp, principal, group, role, g.scope_type, assign=False)
    await session.commit()


async def _group_roles(session: AsyncSession, group_id: uuid.UUID) -> list[tuple[Role, str]]:
    rows = await session.execute(
        select(Role, GroupRole.scope_type)
        .join(GroupRole, GroupRole.role_id == Role.id)
        .where(GroupRole.group_id == group_id)
    )
    return [(r, st) for r, st in rows.all()]


async def _fan_out(
    session: AsyncSession,
    idp: IdpAdminProtocol,
    principal: AuthenticatedPrincipal,
    group: Group,
    role: Role,
    scope_type: str,
    *,
    assign: bool,
) -> None:
    """Applies a group-role change to every member's tokens, with one audited event per member
    whose tokens changed. Members without a sign-in account yet are skipped."""
    scope, client_id = await token_roles.event_scope(session, role, scope_type)
    actor = str(get_caller_uuid(principal))
    for member in await token_roles.group_members(session, group.id):
        if assign:
            changed = await token_roles.grant(session, idp, member, role, scope_type, require_account=False)
        else:
            changed = await token_roles.revoke(session, idp, member, role, scope_type)
        if not changed:
            continue
        await enqueue_outbox_event(
            session,
            event_type=IamEventType.ROLE_ASSIGNED if assign else IamEventType.ROLE_REVOKED,
            aggregate_type="group",
            aggregate_id=str(group.id),
            aggregate_version=group.version,
            payload=RoleMembershipPayload(
                role_id=str(role.id),
                role_name=role.name,
                subject_id=str(member),
                scope=scope,
                client_id=client_id,
                actor_id=actor,
            ),
        )
