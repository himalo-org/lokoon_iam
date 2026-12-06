"""Tests verifying Alembic migrations and PostgreSQL schema integrity."""

from __future__ import annotations

import asyncio
import subprocess
import sys
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

SERVICE_ROOT = Path(__file__).resolve().parent.parent


async def test_alembic_upgrade_head_and_schema_tables(
    db_engine_and_factory: tuple[AsyncEngine, async_sessionmaker[AsyncSession]],
) -> None:
    _, factory = db_engine_and_factory

    current_proc = await asyncio.to_thread(
        subprocess.run,
        [sys.executable, "-m", "alembic", "current"],
        cwd=str(SERVICE_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "20261206_0001 (head)" in current_proc.stdout

    expected_tables = {
        "user_profiles",
        "external_identity_mappings",
        "user_organization_memberships_projection",
        "user_permissions_projection",
        "user_consents",
        "outbox_events",
        "processed_events",
    }
    async with factory() as session:
        rows = (
            await session.execute(
                text(
                    "SELECT tablename FROM pg_tables "
                    "WHERE schemaname = 'public'"
                )
            )
        ).scalars().all()
        assert expected_tables.issubset(set(rows))

        cols = (
            await session.execute(
                text(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema = 'public' AND table_name = 'user_profiles'"
                )
            )
        ).scalars().all()
        col_set = set(cols)
        assert {
            "global_user_id",
            "keycloak_user_id",
            "username",
            "full_name",
            "email",
            "email_verified",
            "phone_number",
            "phone_verified",
            "avatar_url",
            "preferred_language",
            "timezone",
            "status",
            "account_status_reason",
            "tags",
            "preferences",
            "notification_preferences",
            "privacy_preferences",
            "custom_attributes",
            "last_login_at",
            "profile_version",
            "created_at",
            "updated_at",
            "deleted_at",
        }.issubset(col_set)
