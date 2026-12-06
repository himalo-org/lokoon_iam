"""Tests verifying Alembic schema migration and seeded Lokoon catalog."""

from __future__ import annotations

from app.core.seed_data import (
    BASELINE_PERMISSIONS,
    EVENTS_CLIENT_ROLES,
    LOKOON_APPLICATIONS,
    ORGANIZATION_ROLES,
    PLACES_CLIENT_ROLES,
    PLATFORM_ROLES,
)
from app.models.iam import Application, Permission, Role
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession


async def test_nine_lokoon_clients_seeded(db_session: AsyncSession) -> None:
    apps = list((await db_session.execute(select(Application))).scalars())
    client_ids = {a.client_id for a in apps}
    expected = {a["client_id"] for a in LOKOON_APPLICATIONS}
    assert len(expected) == 9
    assert expected.issubset(client_ids)


async def test_roles_and_permissions_seeded(db_session: AsyncSession) -> None:
    roles = list((await db_session.execute(select(Role))).scalars())
    role_names = {(r.scope_type, r.name) for r in roles}

    for r in PLATFORM_ROLES:
        assert ("platform", r["name"]) in role_names
    for r in PLACES_CLIENT_ROLES:
        assert ("application", r["name"]) in role_names
    for r in EVENTS_CLIENT_ROLES:
        assert ("application", r["name"]) in role_names
    for r in ORGANIZATION_ROLES:
        assert ("organization", r["name"]) in role_names

    perms = list((await db_session.execute(select(Permission))).scalars())
    perm_keys = {p.key for p in perms}
    for p in BASELINE_PERMISSIONS:
        assert p["key"] in perm_keys
