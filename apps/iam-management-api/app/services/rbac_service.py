"""RBAC hierarchy cycle detection, permission validation, and effective permission calculation."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import (
    CircularDependencyError,
    PermissionConflictError,
    PermissionDependencyError,
)
from app.models.iam import (
    Group,
    GroupMember,
    GroupRole,
    OrganizationMember,
    Permission,
    Role,
    RolePermission,
    ScopedAssignment,
)


async def detect_role_cycle(
    session: AsyncSession,
    role_id: uuid.UUID | None,
    candidate_parent_id: uuid.UUID | None,
) -> None:
    """Detect circular inheritance in roles.parent_id before persisting."""
    if candidate_parent_id is None:
        return
    if role_id is not None and candidate_parent_id == role_id:
        raise CircularDependencyError("Role cannot reference itself as parent_id")

    visited: set[uuid.UUID] = {role_id} if role_id is not None else set()
    current_id: uuid.UUID | None = candidate_parent_id

    while current_id is not None:
        if current_id in visited:
            raise CircularDependencyError(
                f"Circular role inheritance detected involving role {current_id}"
            )
        visited.add(current_id)
        row = (
            await session.execute(select(Role.parent_id).where(Role.id == current_id))
        ).first()
        current_id = row[0] if row is not None else None


async def detect_group_cycle(
    session: AsyncSession,
    group_id: uuid.UUID | None,
    candidate_parent_group_id: uuid.UUID | None,
) -> None:
    """Detect circular nesting in groups.parent_group_id before persisting."""
    if candidate_parent_group_id is None:
        return
    if group_id is not None and candidate_parent_group_id == group_id:
        raise CircularDependencyError("Group cannot reference itself as parent_group_id")

    visited: set[uuid.UUID] = {group_id} if group_id is not None else set()
    current_id: uuid.UUID | None = candidate_parent_group_id

    while current_id is not None:
        if current_id in visited:
            raise CircularDependencyError(
                f"Circular group hierarchy detected involving group {current_id}"
            )
        visited.add(current_id)
        row = (
            await session.execute(select(Group.parent_group_id).where(Group.id == current_id))
        ).first()
        current_id = row[0] if row is not None else None


async def collect_ancestor_role_ids(session: AsyncSession, start_role_ids: set[uuid.UUID]) -> set[uuid.UUID]:
    """Return start_role_ids plus all transitive parent role IDs (cycle-safe)."""
    all_ids: set[uuid.UUID] = set()
    frontier = set(start_role_ids)
    while frontier:
        rows = (
            await session.execute(select(Role.id, Role.parent_id).where(Role.id.in_(frontier)))
        ).all()
        next_frontier: set[uuid.UUID] = set()
        for rid, pid in rows:
            all_ids.add(rid)
            if pid is not None and pid not in all_ids:
                next_frontier.add(pid)
        frontier = next_frontier
    return all_ids


async def collect_ancestor_group_ids(session: AsyncSession, start_group_ids: set[uuid.UUID]) -> set[uuid.UUID]:
    """Return start_group_ids plus all transitive parent group IDs (cycle-safe)."""
    all_ids: set[uuid.UUID] = set()
    frontier = set(start_group_ids)
    while frontier:
        rows = (
            await session.execute(select(Group.id, Group.parent_group_id).where(Group.id.in_(frontier)))
        ).all()
        next_frontier: set[uuid.UUID] = set()
        for gid, pid in rows:
            all_ids.add(gid)
            if pid is not None and pid not in all_ids:
                next_frontier.add(pid)
        frontier = next_frontier
    return all_ids


async def validate_role_permissions_assignment(
    session: AsyncSession,
    role: Role,
    desired_permissions: list[tuple[Permission, str]],
) -> None:
    """Validate permission dependencies and conflicts for a role (including inherited permissions)."""
    allow_keys: set[str] = set()
    deny_keys: set[str] = set()

    for perm, effect in desired_permissions:
        if effect == "deny":
            deny_keys.add(perm.key)
        else:
            allow_keys.add(perm.key)

    overlap = allow_keys & deny_keys
    if overlap:
        raise PermissionConflictError(
            f"Permissions cannot be both allowed and denied on the same role: {sorted(overlap)}",
            details={"conflicting_permissions": sorted(overlap)},
        )

    inherited_allow: set[str] = set()
    if role.parent_id is not None:
        ancestor_ids = await collect_ancestor_role_ids(session, {role.parent_id})
        if ancestor_ids:
            rp_rows = (
                await session.execute(
                    select(Permission.key, RolePermission.effect)
                    .join(RolePermission, RolePermission.permission_id == Permission.id)
                    .where(RolePermission.role_id.in_(ancestor_ids))
                )
            ).all()
            for key, effect in rp_rows:
                if effect == "allow":
                    inherited_allow.add(key)

    effective_allow = allow_keys | inherited_allow

    for perm, effect in desired_permissions:
        if effect != "allow":
            continue
        missing_deps = [dep for dep in (perm.dependencies or []) if dep not in effective_allow]
        if missing_deps:
            raise PermissionDependencyError(
                f"Permission '{perm.key}' requires missing dependency permission(s): {missing_deps}",
                details={"permission": perm.key, "missing_dependencies": missing_deps},
            )
        conflicts_found = [c for c in (perm.conflicts or []) if c in allow_keys]
        if conflicts_found:
            raise PermissionConflictError(
                f"Permission '{perm.key}' conflicts with permission(s): {conflicts_found}",
                details={"permission": perm.key, "conflicting_permissions": conflicts_found},
            )


@dataclass
class EffectivePermissionsResult:
    user_id: uuid.UUID
    organization_id: uuid.UUID | None
    app_id: uuid.UUID | None
    roles: list[str] = field(default_factory=list)
    allowed_permissions: list[str] = field(default_factory=list)
    denied_permissions: list[str] = field(default_factory=list)
    effective_permissions: list[str] = field(default_factory=list)
    missing_dependencies: dict[str, list[str]] = field(default_factory=dict)


async def calculate_effective_permissions(
    session: AsyncSession,
    user_id: uuid.UUID,
    *,
    organization_id: uuid.UUID | None = None,
    app_id: uuid.UUID | None = None,
    now: datetime | None = None,
) -> EffectivePermissionsResult:
    """Compute effective permissions across scoped assignments, nested groups, org memberships, and role hierarchy."""
    current_time = now or datetime.now(UTC)

    assignment_stmt = select(ScopedAssignment).where(
        ScopedAssignment.user_id == user_id,
        ScopedAssignment.revoked_at.is_(None),
    )
    assignments = list((await session.execute(assignment_stmt)).scalars())

    direct_role_ids: set[uuid.UUID] = set()
    for a in assignments:
        if a.expires_at is not None and a.expires_at <= current_time:
            continue
        if a.scope_type == "organization" and organization_id is not None:
            if a.scope_id != str(organization_id):
                continue
        if a.scope_type == "application" and app_id is not None:
            if a.scope_id != str(app_id):
                continue
        direct_role_ids.add(a.role_id)

    member_group_ids = set(
        (
            await session.execute(
                select(GroupMember.group_id).where(GroupMember.user_id == user_id)
            )
        ).scalars()
    )
    if member_group_ids:
        all_group_ids = await collect_ancestor_group_ids(session, member_group_ids)
        if organization_id is not None:
            filtered_group_ids = set(
                (
                    await session.execute(
                        select(Group.id).where(
                            Group.id.in_(all_group_ids),
                            (Group.organization_id == organization_id) | (Group.organization_id.is_(None)),
                        )
                    )
                ).scalars()
            )
        else:
            filtered_group_ids = all_group_ids

        if filtered_group_ids:
            group_role_rows = (
                await session.execute(
                    select(GroupRole).where(GroupRole.group_id.in_(filtered_group_ids))
                )
            ).scalars()
            for gr in group_role_rows:
                if gr.scope_type == "organization" and organization_id is not None and gr.scope_id != str(organization_id):
                    continue
                if gr.scope_type == "application" and app_id is not None and gr.scope_id != str(app_id):
                    continue
                direct_role_ids.add(gr.role_id)

    org_member_stmt = select(OrganizationMember).where(
        OrganizationMember.user_id == user_id,
        OrganizationMember.status == "active",
    )
    if organization_id is not None:
        org_member_stmt = org_member_stmt.where(OrganizationMember.organization_id == organization_id)
    org_memberships = list((await session.execute(org_member_stmt)).scalars())
    org_role_names: set[str] = set()
    for om in org_memberships:
        org_role_names.update(om.roles or [])

    if org_role_names:
        org_role_ids = set(
            (
                await session.execute(
                    select(Role.id).where(
                        Role.scope_type == "organization",
                        Role.name.in_(org_role_names),
                    )
                )
            ).scalars()
        )
        direct_role_ids.update(org_role_ids)

    all_role_ids = await collect_ancestor_role_ids(session, direct_role_ids)
    role_names: list[str] = []
    allowed: set[str] = set()
    denied: set[str] = set()
    perm_deps_map: dict[str, list[str]] = {}

    if all_role_ids:
        role_objs = list((await session.execute(select(Role).where(Role.id.in_(all_role_ids)))).scalars())
        role_names = sorted({r.name for r in role_objs})

        rp_stmt = (
            select(Permission, RolePermission.effect)
            .join(RolePermission, RolePermission.permission_id == Permission.id)
            .where(RolePermission.role_id.in_(all_role_ids))
        )
        if app_id is not None:
            rp_stmt = rp_stmt.where((Permission.app_id == app_id) | (Permission.app_id.is_(None)))

        for perm, effect in (await session.execute(rp_stmt)).all():
            perm_deps_map[perm.key] = list(perm.dependencies or [])
            if effect == "deny":
                denied.add(perm.key)
            else:
                allowed.add(perm.key)

    effective = allowed - denied
    missing_deps: dict[str, list[str]] = {}
    for pkey in sorted(effective):
        missing = [d for d in perm_deps_map.get(pkey, []) if d not in effective]
        if missing:
            missing_deps[pkey] = missing

    return EffectivePermissionsResult(
        user_id=user_id,
        organization_id=organization_id,
        app_id=app_id,
        roles=role_names,
        allowed_permissions=sorted(allowed),
        denied_permissions=sorted(denied),
        effective_permissions=sorted(effective),
        missing_dependencies=missing_deps,
    )
