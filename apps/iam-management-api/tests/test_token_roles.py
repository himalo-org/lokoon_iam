"""Roles granted in the IAM API reach the user's tokens (auth-service role mappings), and leave again."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from app.clients.idp_admin import InMemoryIdpAdminClient
from app.core.seed_data import stable_uuid
from app.models.iam import OutboxEvent, ScopedAssignment
from app.services import token_roles
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

PLACES_API = str(stable_uuid("auth-client", "lokoon-places-api"))


def sign_in_account(idp: InMemoryIdpAdminClient) -> tuple[str, str]:
    """A user with a sign-in account: (IAM global id, auth-service id)."""
    global_id, idp_id = str(uuid.uuid4()), str(uuid.uuid4())
    idp.users[idp_id] = {"id": idp_id, "username": f"u-{idp_id[:8]}", "attributes": {"global_user_id": [global_id]}}
    return global_id, idp_id


def places_roles(idp: InMemoryIdpAdminClient, idp_id: str) -> set[str]:
    return idp.user_client_roles.get((idp_id, PLACES_API), set())


async def role_id(api: AsyncClient, headers: dict, name: str) -> str:
    roles = (await api.get("/api/v1/roles", headers=headers)).json()
    return next(r["id"] for r in roles if r["name"] == name)


def super_admin(token_factory) -> dict:
    return {"Authorization": f"Bearer {token_factory(roles=['super_admin'], amr=['webauthn'])}"}


async def test_assign_and_revoke_reach_tokens(
    api_client: AsyncClient, token_factory, idp_mock, db_session: AsyncSession
) -> None:
    headers = super_admin(token_factory)
    gid, idp_id = sign_in_account(idp_mock)

    # places.admin at platform scope -> client role of lokoon-places-api (resource_access), not a realm role.
    places = await api_client.post(
        "/api/v1/assignments",
        json={"user_id": gid, "role_id": await role_id(api_client, headers, "places.admin"), "scope_type": "platform"},
        headers=headers,
    )
    assert places.status_code == 201, places.text
    assert places_roles(idp_mock, idp_id) == {"places.admin"}
    assert "places.admin" not in idp_mock.user_realm_roles.get(idp_id, set())

    auditor = await api_client.post(
        "/api/v1/assignments",
        json={"user_id": gid, "role_id": await role_id(api_client, headers, "auditor"), "scope_type": "platform"},
        headers=headers,
    )
    assert auditor.status_code == 201, auditor.text
    assert idp_mock.user_realm_roles[idp_id] == {"auditor"}

    shown = (await api_client.get(f"/api/v1/users/{gid}/token-roles", headers=headers)).json()
    assert shown["realm_roles"] == ["auditor"]
    assert shown["client_roles"] == {"lokoon-places-api": ["places.admin"]}

    # The event says where the role landed, so user-service files it as a client role.
    ev = (
        await db_session.execute(select(OutboxEvent).where(OutboxEvent.aggregate_id == places.json()["id"]))
    ).scalar_one()
    assert (ev.payload["scope"], ev.payload["client_id"]) == ("client", "lokoon-places-api")

    r = await api_client.delete(f"/api/v1/assignments/{places.json()['id']}", headers=headers)
    assert r.status_code == 204, r.text
    assert places_roles(idp_mock, idp_id) == set()
    assert idp_mock.user_realm_roles[idp_id] == {"auditor"}


async def test_organization_scope_stays_out_of_tokens(api_client: AsyncClient, token_factory, idp_mock) -> None:
    headers = super_admin(token_factory)
    org = (
        await api_client.post("/api/v1/organizations", json={"slug": "org-t", "name": "Org T"}, headers=headers)
    ).json()
    gid, idp_id = sign_in_account(idp_mock)
    r = await api_client.post(
        "/api/v1/assignments",
        json={
            "user_id": gid,
            "role_id": await role_id(api_client, headers, "places.admin"),
            "scope_type": "organization",
            "scope_id": org["id"],
        },
        headers=headers,
    )
    assert r.status_code == 201, r.text
    # A token is the same in every organization: an org-scoped places.admin must not act platform-wide.
    assert places_roles(idp_mock, idp_id) == set()
    assert idp_mock.user_realm_roles.get(idp_id, set()) == set()


async def test_group_roles_reach_members_and_leave_with_them(
    api_client: AsyncClient, token_factory, idp_mock
) -> None:
    headers = super_admin(token_factory)
    editor = await role_id(api_client, headers, "places.editor")
    group = (await api_client.post("/api/v1/groups", json={"name": "editors"}, headers=headers)).json()
    first, first_idp = sign_in_account(idp_mock)
    await api_client.post(f"/api/v1/groups/{group['id']}/members", json={"user_id": first}, headers=headers)

    # Role given to the group: existing members get it.
    r = await api_client.post(
        f"/api/v1/groups/{group['id']}/roles", json={"role_id": editor, "scope_type": "platform"}, headers=headers
    )
    assert r.status_code == 201, r.text
    assert places_roles(idp_mock, first_idp) == {"places.editor"}

    # A member added later gets it; one removed loses it.
    second, second_idp = sign_in_account(idp_mock)
    r = await api_client.post(f"/api/v1/groups/{group['id']}/members", json={"user_id": second}, headers=headers)
    assert r.status_code == 201, r.text
    assert places_roles(idp_mock, second_idp) == {"places.editor"}
    r = await api_client.delete(f"/api/v1/groups/{group['id']}/members/{second}", headers=headers)
    assert r.status_code == 204, r.text
    assert places_roles(idp_mock, second_idp) == set()

    # A direct grant keeps the role when the group's grant goes away.
    direct = await api_client.post(
        "/api/v1/assignments", json={"user_id": first, "role_id": editor, "scope_type": "platform"}, headers=headers
    )
    assert direct.status_code == 201, direct.text
    r = await api_client.delete(f"/api/v1/groups/{group['id']}/roles/{editor}", headers=headers)
    assert r.status_code == 204, r.text
    assert places_roles(idp_mock, first_idp) == {"places.editor"}
    await api_client.delete(f"/api/v1/assignments/{direct.json()['id']}", headers=headers)
    assert places_roles(idp_mock, first_idp) == set()


async def test_no_escalation_through_the_sync(api_client: AsyncClient, token_factory, idp_mock) -> None:
    """The boundary check still runs first: an iam_admin can't put super_admin into anyone's token."""
    headers = {"Authorization": f"Bearer {token_factory(roles=['iam_admin'], amr=['webauthn'])}"}
    gid, idp_id = sign_in_account(idp_mock)
    r = await api_client.post(
        "/api/v1/assignments",
        json={"user_id": gid, "role_id": await role_id(api_client, headers, "super_admin"), "scope_type": "platform"},
        headers=headers,
    )
    assert r.status_code == 403
    assert idp_mock.user_realm_roles.get(idp_id, set()) == set()


async def test_backfill_and_expiry(
    api_client: AsyncClient, token_factory, idp_mock, db_session: AsyncSession
) -> None:
    headers = super_admin(token_factory)
    admin_role = uuid.UUID(await role_id(api_client, headers, "places.admin"))
    gid, idp_id = sign_in_account(idp_mock)
    # Granted before this fix: in the IAM database only.
    old = ScopedAssignment(user_id=uuid.UUID(gid), role_id=admin_role, scope_type="platform", granted_by=uuid.uuid4())
    db_session.add(old)
    await db_session.commit()

    dry = (await api_client.post("/api/v1/reconcile/idp", json={"dry_run": True}, headers=headers)).json()
    wanted = {"user_id": gid, "role_id": str(admin_role), "client_id": "lokoon-places-api", "role": "places.admin"}
    assert wanted in dry["role_mappings_added"]
    assert places_roles(idp_mock, idp_id) == set()
    done = (await api_client.post("/api/v1/reconcile/idp", json={"dry_run": False}, headers=headers)).json()
    assert wanted in done["role_mappings_added"]
    assert places_roles(idp_mock, idp_id) == {"places.admin"}
    audit = (
        await db_session.execute(select(OutboxEvent).where(OutboxEvent.aggregate_type == "role_mapping_backfill"))
    ).scalars().all()
    assert [e.payload["subject_id"] for e in audit] == [gid]
    # Idempotent: nothing left to add.
    again = (await api_client.post("/api/v1/reconcile/idp", json={"dry_run": False}, headers=headers)).json()
    assert wanted not in again["role_mappings_added"]

    # Past its end time (a JIT grant), the assignment is revoked and the role leaves the token.
    await db_session.refresh(old)
    old.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    await db_session.commit()
    assert await token_roles.expire_assignments(db_session, idp_mock) == 1
    await db_session.refresh(old)
    assert old.revoked_at is not None
    assert places_roles(idp_mock, idp_id) == set()
