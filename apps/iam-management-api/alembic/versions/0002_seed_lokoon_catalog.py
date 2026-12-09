"""Seed canonical Lokoon applications, roles, and baseline permissions.

Revision ID: 0002_seed_lokoon_catalog
Revises: 0001_initial_iam_schema
Create Date: 2026-12-06 10:01:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from app.core.seed_data import (
    BASELINE_PERMISSIONS,
    EVENTS_CLIENT_ROLES,
    LOKOON_APPLICATIONS,
    ORGANIZATION_ROLES,
    PLACES_CLIENT_ROLES,
    PLATFORM_ROLES,
    stable_uuid,
)
from sqlalchemy.dialects import postgresql

revision: str = "0002_seed_lokoon_catalog"
down_revision: str | Sequence[str] | None = "0001_initial_iam_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    apps_table = sa.table(
        "applications",
        sa.column("id", postgresql.UUID(as_uuid=True)),
        sa.column("client_id", sa.String()),
        sa.column("name", sa.String()),
        sa.column("description", sa.Text()),
        sa.column("client_type", sa.String()),
        sa.column("status", sa.String()),
        sa.column("allowed_redirect_uris", postgresql.JSONB()),
        sa.column("allowed_origins", postgresql.JSONB()),
        sa.column("logout_redirect_uris", postgresql.JSONB()),
        sa.column("scopes", postgresql.JSONB()),
        sa.column("optional_scopes", postgresql.JSONB()),
        sa.column("audiences", postgresql.JSONB()),
        sa.column("branding", postgresql.JSONB()),
        sa.column("session_policy", postgresql.JSONB()),
        sa.column("auth_policy", postgresql.JSONB()),
    )

    op.bulk_insert(
        apps_table,
        [
            {
                "id": stable_uuid("app", app["client_id"]),
                "client_id": app["client_id"],
                "name": app["name"],
                "description": app["description"],
                "client_type": app["client_type"],
                "status": "active",
                "allowed_redirect_uris": app.get("allowed_redirect_uris", []),
                "allowed_origins": app["allowed_origins"],
                "logout_redirect_uris": app.get("logout_redirect_uris", []),
                "scopes": app["scopes"],
                "optional_scopes": app["optional_scopes"],
                "audiences": app["audiences"],
                "branding": app["branding"],
                "session_policy": app["session_policy"],
                "auth_policy": app["auth_policy"],
            }
            for app in LOKOON_APPLICATIONS
        ],
    )

    roles_table = sa.table(
        "roles",
        sa.column("id", postgresql.UUID(as_uuid=True)),
        sa.column("name", sa.String()),
        sa.column("description", sa.Text()),
        sa.column("scope_type", sa.String()),
        sa.column("app_id", postgresql.UUID(as_uuid=True)),
        sa.column("organization_id", postgresql.UUID(as_uuid=True)),
        sa.column("is_composite", sa.Boolean()),
        sa.column("hierarchy_level", sa.Integer()),
        sa.column("is_system", sa.Boolean()),
    )

    role_rows = []
    for role in PLATFORM_ROLES:
        role_rows.append(
            {
                "id": stable_uuid("role:platform", role["name"]),
                "name": role["name"],
                "description": role["description"],
                "scope_type": "platform",
                "app_id": None,
                "organization_id": None,
                "is_composite": role["is_composite"],
                "hierarchy_level": role["hierarchy_level"],
                "is_system": True,
            }
        )

    places_app_id = stable_uuid("app", "lokoon-places-api")
    for role in PLACES_CLIENT_ROLES:
        role_rows.append(
            {
                "id": stable_uuid("role:places", role["name"]),
                "name": role["name"],
                "description": role["description"],
                "scope_type": "application",
                "app_id": places_app_id,
                "organization_id": None,
                "is_composite": False,
                "hierarchy_level": role["hierarchy_level"],
                "is_system": True,
            }
        )

    events_app_id = stable_uuid("app", "lokoon-events-api")
    for role in EVENTS_CLIENT_ROLES:
        role_rows.append(
            {
                "id": stable_uuid("role:events", role["name"]),
                "name": role["name"],
                "description": role["description"],
                "scope_type": "application",
                "app_id": events_app_id,
                "organization_id": None,
                "is_composite": False,
                "hierarchy_level": role["hierarchy_level"],
                "is_system": True,
            }
        )

    for role in ORGANIZATION_ROLES:
        role_rows.append(
            {
                "id": stable_uuid("role:org", role["name"]),
                "name": role["name"],
                "description": role["description"],
                "scope_type": "organization",
                "app_id": None,
                "organization_id": None,
                "is_composite": False,
                "hierarchy_level": role["hierarchy_level"],
                "is_system": True,
            }
        )

    op.bulk_insert(roles_table, role_rows)

    perms_table = sa.table(
        "permissions",
        sa.column("id", postgresql.UUID(as_uuid=True)),
        sa.column("key", sa.String()),
        sa.column("category", sa.String()),
        sa.column("app_id", postgresql.UUID(as_uuid=True)),
        sa.column("resource", sa.String()),
        sa.column("action", sa.String()),
        sa.column("description", sa.Text()),
        sa.column("dependencies", postgresql.JSONB()),
        sa.column("conflicts", postgresql.JSONB()),
    )

    op.bulk_insert(
        perms_table,
        [
            {
                "id": stable_uuid("perm", perm["key"]),
                "key": perm["key"],
                "category": perm["category"],
                "app_id": stable_uuid("app", "lokoon-iam-management-api"),
                "resource": perm["resource"],
                "action": perm["action"],
                "description": f"{perm['action']} on {perm['resource']}",
                "dependencies": perm["dependencies"],
                "conflicts": perm["conflicts"],
            }
            for perm in BASELINE_PERMISSIONS
        ],
    )


def downgrade() -> None:
    perm_ids = [stable_uuid("perm", p["key"]) for p in BASELINE_PERMISSIONS]
    op.execute(sa.text("DELETE FROM permissions WHERE id = ANY(:ids)").bindparams(ids=perm_ids))

    role_ids = (
        [stable_uuid("role:platform", r["name"]) for r in PLATFORM_ROLES]
        + [stable_uuid("role:places", r["name"]) for r in PLACES_CLIENT_ROLES]
        + [stable_uuid("role:events", r["name"]) for r in EVENTS_CLIENT_ROLES]
        + [stable_uuid("role:org", r["name"]) for r in ORGANIZATION_ROLES]
    )
    op.execute(sa.text("DELETE FROM roles WHERE id = ANY(:ids)").bindparams(ids=role_ids))

    app_ids = [stable_uuid("app", a["client_id"]) for a in LOKOON_APPLICATIONS]
    op.execute(sa.text("DELETE FROM applications WHERE id = ANY(:ids)").bindparams(ids=app_ids))
