"""PostgreSQL immutability trigger verification test against lokoon_audit."""

from __future__ import annotations

import os
from uuid import uuid4

import pytest
from audit_service.db import create_engine_and_session_factory
from audit_service.repository import append_audit_event, verify_hash_chain
from audit_service.schemas import AuditEventIngestRequest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError


async def test_postgres_audit_log_immutability_trigger() -> None:
    pg_url = os.getenv(
        "AUDIT_TEST_PG_URL",
        "postgresql+asyncpg://lokoon_audit_user:dev_audit_db_pass_change_me@127.0.0.1:5433/lokoon_audit",
    )
    engine, session_factory = create_engine_and_session_factory(pg_url)
    try:
        async with engine.connect() as conn:
            has_table = (
                await conn.execute(
                    text("SELECT to_regclass('public.audit_logs') IS NOT NULL")
                )
            ).scalar_one()
    except Exception as exc:
        await engine.dispose()
        pytest.skip(f"PostgreSQL lokoon_audit not available: {exc}")

    if not has_table:
        await engine.dispose()
        pytest.skip("audit_logs table not migrated yet")

    event_id = f"pg-immutability-test-{uuid4()}"
    try:
        async with session_factory() as session:
            outcome = await append_audit_event(
                session,
                AuditEventIngestRequest(
                    event_id=event_id,
                    actor_id="pg-test-actor",
                    actor_type="service",
                    resource="audit",
                    action="immutability.probe",
                    result="success",
                    correlation_id=f"cid-{uuid4()}",
                    metadata={"password": "should_be_redacted"},
                ),
            )
            assert outcome.log.safe_metadata["password"] == "[REDACTED]"

        # Attempt UPDATE -> must be rejected by trg_audit_logs_immutable
        async with session_factory() as session:
            with pytest.raises(DBAPIError) as exc_info:
                await session.execute(
                    text("UPDATE audit_logs SET action = 'tampered' WHERE event_id = :eid"),
                    {"eid": event_id},
                )
                await session.commit()
            await session.rollback()
            assert "immutable append-only" in str(exc_info.value)

        # Attempt DELETE -> must be rejected by trg_audit_logs_immutable
        async with session_factory() as session:
            with pytest.raises(DBAPIError) as exc_info:
                await session.execute(
                    text("DELETE FROM audit_logs WHERE event_id = :eid"),
                    {"eid": event_id},
                )
                await session.commit()
            await session.rollback()
            assert "immutable append-only" in str(exc_info.value)

        # Chain remains intact
        async with session_factory() as session:
            report = await verify_hash_chain(session)
            assert report.valid is True
    finally:
        await engine.dispose()
