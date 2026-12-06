"""Add auth_mode and keycloak_realm columns to applications for SSO vs isolated realm isolation.

Revision ID: 0003_application_auth_isolation
Revises: 0002_seed_lokoon_catalog
Create Date: 2026-12-06 16:58:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_application_auth_isolation"
down_revision: str | Sequence[str] | None = "0002_seed_lokoon_catalog"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "applications",
        sa.Column("auth_mode", sa.String(32), nullable=False, server_default="shared_sso"),
    )
    op.add_column(
        "applications",
        sa.Column("keycloak_realm", sa.String(128), nullable=True, server_default="lokoon"),
    )
    op.create_check_constraint(
        "ck_applications_auth_mode",
        "applications",
        "auth_mode IN ('shared_sso', 'isolated_realm', 'external_independent')",
    )
    op.create_index("ix_applications_auth_mode", "applications", ["auth_mode"])
    op.create_index("ix_applications_keycloak_realm", "applications", ["keycloak_realm"])


def downgrade() -> None:
    op.drop_index("ix_applications_keycloak_realm", table_name="applications")
    op.drop_index("ix_applications_auth_mode", table_name="applications")
    op.drop_constraint("ck_applications_auth_mode", "applications", type_="check")
    op.drop_column("applications", "keycloak_realm")
    op.drop_column("applications", "auth_mode")
