"""What reaches access tokens: auth-service role mappings, kept in step with IAM grants.

auth-service builds `realm_access` / `resource_access` from its own role mappings only, so each IAM
grant that belongs in tokens is mirrored there, before the IAM change commits:

- A platform role (super_admin, iam_admin, auditor, user...) -> realm role (`realm_access`).
- An application role (places.*, events.*) -> client role of that role's application, e.g.
  places.admin -> `resource_access["lokoon-places-api"].roles`.
- Organization roles, and any grant scoped to an organization, never reach tokens: a token is the
  same in every organization, so an org-scoped places.admin would act platform-wide. Apps check
  those through the IAM API (effective permissions).
- Grant scope "platform" and "application" both put the role in the token: for a client role,
  "platform" means every tenant of that product.

auth-service has no groups, so a group's roles are mapped onto each member. Revoking removes a
mapping only when no other active IAM grant (direct or through a group) still gives that role.
A role change shows up at the user's next sign-in or token refresh.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from lokoon_events import IamEventType, RoleMembershipPayload
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.clients.idp_admin import IdpAdminProtocol
from app.core.exceptions import IdpSyncError, ValidationError
from app.models.iam import Application, GroupMember, GroupRole, Role, ScopedAssignment
from app.services.outbox_service import enqueue_outbox_event

TOKEN_SCOPES = ("platform", "application")

TokenRole = tuple[str | None, str]  # (client_id, or None for a realm role; role name)


async def token_role(session: AsyncSession, role: Role) -> TokenRole | None:
    """Where `role` lives in a token, or None if it stays IAM-side (organization roles)."""
    if role.scope_type == "platform":
        return (None, role.name)
    if role.scope_type == "application" and role.app_id:
        app = await session.get(Application, role.app_id)
        if app is not None:
            return (app.client_id, role.name)
    return None


async def granted_token_roles(session: AsyncSession, user_id: uuid.UUID) -> dict[TokenRole, uuid.UUID]:
    """Token roles the user's active IAM grants give (direct and through groups) -> IAM role id."""
    now = datetime.now(UTC)
    direct = select(ScopedAssignment.role_id).where(
        ScopedAssignment.user_id == user_id,
        ScopedAssignment.revoked_at.is_(None),
        or_(ScopedAssignment.expires_at.is_(None), ScopedAssignment.expires_at > now),
        ScopedAssignment.scope_type.in_(TOKEN_SCOPES),
    )
    # ponytail: direct members only; parent-group inheritance isn't expanded into tokens.
    via_groups = (
        select(GroupRole.role_id)
        .join(GroupMember, GroupMember.group_id == GroupRole.group_id)
        .where(GroupMember.user_id == user_id, GroupRole.scope_type.in_(TOKEN_SCOPES))
    )
    roles = (
        await session.execute(select(Role).where(or_(Role.id.in_(direct), Role.id.in_(via_groups))))
    ).scalars()
    out: dict[TokenRole, uuid.UUID] = {}
    for role in roles:
        tr = await token_role(session, role)
        if tr is not None:
            out[tr] = role.id
    return out


async def _client_uuid(session: AsyncSession, idp: IdpAdminProtocol, client_id: str) -> str:
    app = (
        await session.execute(select(Application).where(Application.client_id == client_id))
    ).scalar_one_or_none()
    if app is not None and app.idp_client_uuid:
        return app.idp_client_uuid
    found = await idp.list_clients(client_id)
    if not found:
        raise IdpSyncError(f"Client {client_id} isn't registered in auth-service; run reconcile first")
    return str(found[0]["id"])


async def _map(
    session: AsyncSession,
    idp: IdpAdminProtocol,
    idp_user: str,
    tr: TokenRole,
    *,
    add: bool,
    description: str | None = None,
) -> None:
    client_id, name = tr
    body = [{"name": name}]
    if client_id is None:
        if add:
            if name not in {r.get("name") for r in await idp.list_realm_roles()}:
                await idp.create_realm_role(name, description)
            await idp.assign_realm_roles_to_user(idp_user, body)
        else:
            await idp.revoke_realm_roles_from_user(idp_user, body)
        return
    client_uuid = await _client_uuid(session, idp, client_id)
    if add:
        if name not in {r.get("name") for r in await idp.list_client_roles(client_uuid)}:
            await idp.create_client_role(client_uuid, name, description)
        await idp.assign_client_roles_to_user(idp_user, client_uuid, body)
    else:
        await idp.revoke_client_roles_from_user(idp_user, client_uuid, body)


async def grant(
    session: AsyncSession,
    idp: IdpAdminProtocol,
    user_id: uuid.UUID,
    role: Role,
    scope_type: str,
    *,
    require_account: bool = True,
) -> bool:
    """Maps `role` onto the user's sign-in account. False: nothing to map (or, with
    `require_account=False`, the user has no sign-in account yet)."""
    if scope_type not in TOKEN_SCOPES:
        return False
    tr = await token_role(session, role)
    if tr is None:
        return False
    idp_user = await idp.find_user_by_global_id(str(user_id))
    if idp_user is None:
        if require_account:
            raise ValidationError(f"User {user_id} has no sign-in account, so the role can't reach tokens")
        return False
    await _map(session, idp, idp_user, tr, add=True, description=role.description)
    return True


async def revoke(
    session: AsyncSession,
    idp: IdpAdminProtocol,
    user_id: uuid.UUID,
    role: Role,
    scope_type: str,
) -> bool:
    """Unmaps `role` unless another active grant still gives it. Call after the IAM change is
    flushed, so that grant no longer counts."""
    if scope_type not in TOKEN_SCOPES:
        return False
    tr = await token_role(session, role)
    if tr is None or tr in await granted_token_roles(session, user_id):
        return False
    idp_user = await idp.find_user_by_global_id(str(user_id))
    if idp_user is None:
        return False
    await _map(session, idp, idp_user, tr, add=False)
    return True


async def group_members(session: AsyncSession, group_id: uuid.UUID) -> list[uuid.UUID]:
    return list(
        (await session.execute(select(GroupMember.user_id).where(GroupMember.group_id == group_id))).scalars()
    )


def _mapped(mappings: dict[str, Any]) -> set[TokenRole]:
    have: set[TokenRole] = {(None, r["name"]) for r in mappings.get("realmMappings", [])}
    for client_id, entry in (mappings.get("clientMappings") or {}).items():
        have |= {(client_id, r["name"]) for r in entry.get("mappings", [])}
    return have


async def backfill(session: AsyncSession, idp: IdpAdminProtocol, *, dry_run: bool) -> list[dict[str, Any]]:
    """Adds every mapping the active IAM grants call for but auth-service lacks. Additive only:
    it never removes a role that was given in auth-service directly."""
    now = datetime.now(UTC)
    users = set(
        (
            await session.execute(
                select(ScopedAssignment.user_id).where(
                    ScopedAssignment.revoked_at.is_(None),
                    or_(ScopedAssignment.expires_at.is_(None), ScopedAssignment.expires_at > now),
                )
            )
        ).scalars()
    ) | set(
        (
            await session.execute(
                select(GroupMember.user_id).join(GroupRole, GroupRole.group_id == GroupMember.group_id)
            )
        ).scalars()
    )
    added: list[dict[str, Any]] = []
    for user_id in sorted(users, key=str):
        wanted = await granted_token_roles(session, user_id)
        if not wanted:
            continue
        idp_user = await idp.find_user_by_global_id(str(user_id))
        if idp_user is None:
            continue
        missing = wanted.keys() - _mapped(await idp.get_user_role_mappings(idp_user))
        for tr in sorted(missing, key=lambda t: (t[0] or "", t[1])):
            if not dry_run:
                await _map(session, idp, idp_user, tr, add=True)
            added.append(
                {"user_id": str(user_id), "role_id": str(wanted[tr]), "client_id": tr[0], "role": tr[1]}
            )
    return added


async def effective_token_roles(idp: IdpAdminProtocol, user_id: uuid.UUID) -> dict[str, Any]:
    """The roles the user's next token will carry, as auth-service holds them."""
    idp_user = await idp.find_user_by_global_id(str(user_id))
    if idp_user is None:
        return {"user_id": str(user_id), "idp_user_id": None, "realm_roles": [], "client_roles": {}}
    have = _mapped(await idp.get_user_role_mappings(idp_user))
    clients: dict[str, list[str]] = {}
    for client_id, name in have:
        if client_id is not None:
            clients.setdefault(client_id, []).append(name)
    return {
        "user_id": str(user_id),
        "idp_user_id": idp_user,
        "realm_roles": sorted(n for c, n in have if c is None),
        "client_roles": {c: sorted(ns) for c, ns in sorted(clients.items())},
    }


async def event_scope(session: AsyncSession, role: Role, scope_type: str) -> tuple[str, str | None]:
    """(scope, client_id) for ROLE_ASSIGNED / ROLE_REVOKED: where the grant lands, so consumers
    (user-service's projection) file places.admin as a client role, not a realm role."""
    tr = await token_role(session, role) if scope_type in TOKEN_SCOPES else None
    if tr is None:
        return ("organization", None)
    return ("realm", None) if tr[0] is None else ("client", tr[0])


async def expire_assignments(session: AsyncSession, idp: IdpAdminProtocol) -> int:
    """Ends assignments past `expires_at` (JIT grants): marks them revoked, takes the role out of
    tokens unless something else still grants it, and records ROLE_REVOKED. Returns how many."""
    now = datetime.now(UTC)
    expired = list(
        (
            await session.execute(
                select(ScopedAssignment)
                .where(ScopedAssignment.revoked_at.is_(None), ScopedAssignment.expires_at <= now)
                .with_for_update(skip_locked=True)  # several replicas: each row once
                .limit(100)
            )
        ).scalars()
    )
    for a in expired:
        a.revoked_at = now
    await session.flush()
    for a in expired:
        role = await session.get(Role, a.role_id)
        if role is None:
            continue
        await revoke(session, idp, a.user_id, role, a.scope_type)
        scope, client_id = await event_scope(session, role, a.scope_type)
        await enqueue_outbox_event(
            session,
            event_type=IamEventType.ROLE_REVOKED,
            aggregate_type="scoped_assignment",
            aggregate_id=str(a.id),
            aggregate_version=a.version,
            payload=RoleMembershipPayload(
                role_id=str(role.id),
                role_name=role.name,
                subject_id=str(a.user_id),
                scope=scope,
                client_id=client_id,
                organization_id=a.scope_id if a.scope_type == "organization" else None,
                actor_id=None,
            ),
        )
    await session.commit()
    return len(expired)
