"""Tests for hash-chain integrity, tamper detection, RabbitMQ event consumption, and alerts."""

from __future__ import annotations

from audit_service.consumer import AuditEventConsumer
from audit_service.hashchain import GENESIS_HASH
from audit_service.models import AuditLog, SecurityAlert
from audit_service.repository import append_audit_event, verify_hash_chain
from audit_service.schemas import AuditEventIngestRequest
from lokoon_events.events import (
    IamEventType,
    RoleMembershipPayload,
    SecurityAlertPayload,
    SessionRevokedPayload,
    build_event,
)
from sqlalchemy import select, text


async def test_hash_chain_links_and_detects_tampering(audit_app) -> None:
    async with audit_app.state.session_factory() as session:
        o1 = await append_audit_event(
            session,
            AuditEventIngestRequest(
                actor_id="admin-1",
                actor_type="admin",
                target_id="user-1",
                resource="user",
                action="iam.user.created",
                result="success",
                correlation_id="cid-chain-1",
            ),
        )
        o2 = await append_audit_event(
            session,
            AuditEventIngestRequest(
                actor_id="admin-1",
                actor_type="admin",
                target_id="user-1",
                resource="user",
                action="iam.user.verified",
                result="success",
                correlation_id="cid-chain-2",
            ),
        )
        o3 = await append_audit_event(
            session,
            AuditEventIngestRequest(
                actor_id="admin-1",
                actor_type="admin",
                target_id="user-1",
                resource="user",
                action="iam.user.updated",
                result="success",
                correlation_id="cid-chain-3",
            ),
        )

        assert o1.log.sequence_number == 1
        assert o1.log.previous_hash == GENESIS_HASH
        assert o2.log.sequence_number == 2
        assert o2.log.previous_hash == o1.log.payload_hash
        assert o3.log.sequence_number == 3
        assert o3.log.previous_hash == o2.log.payload_hash

        ok_report = await verify_hash_chain(session)
        assert ok_report.valid is True
        assert ok_report.checked_count == 3
        assert ok_report.head_hash == o3.log.payload_hash

        # Tamper directly with row #2 in SQLite (simulating unauthorized DB edit)
        await session.execute(
            text("UPDATE audit_logs SET action = 'tampered.action' WHERE sequence_number = 2")
        )
        await session.commit()

    async with audit_app.state.session_factory() as verify_session:
        tamper_report = await verify_hash_chain(verify_session)
        assert tamper_report.valid is False
        assert tamper_report.first_broken_sequence == 2
        assert "tampered" in (tamper_report.broken_reason or "").lower()


async def test_security_alerts_generated_for_risky_events(audit_app) -> None:
    consumer = AuditEventConsumer(audit_app.state.settings, audit_app.state.session_factory)

    # 1. Explicit iam.security.alert
    sec_event = build_event(
        event_type=IamEventType.SECURITY_ALERT,
        aggregate_id="alert-001",
        aggregate_version=1,
        correlation_id="cid-alert-1",
        producer="keycloak-listener",
        payload=SecurityAlertPayload(
            alert_id="alert-001",
            severity="critical",
            category="token_reuse",
            subject_id="user-99",
            details={"session_id": "sess-1"},
        ),
    )
    await consumer.handle_envelope(sec_event)
    # Duplicate delivery must be ignored idempotently
    await consumer.handle_envelope(sec_event)

    # 2. Privileged role assignment
    priv_role_event = build_event(
        event_type=IamEventType.ROLE_ASSIGNED,
        aggregate_id="role-super",
        aggregate_version=1,
        correlation_id="cid-alert-2",
        producer="iam-management-api",
        payload=RoleMembershipPayload(
            role_id="role-super",
            role_name="super_admin",
            subject_id="user-55",
            actor_id="admin-0",
        ),
    )
    await consumer.handle_envelope(priv_role_event)

    # 3. Suspicious session revocation
    susp_sess_event = build_event(
        event_type=IamEventType.SESSION_REVOKED,
        aggregate_id="user-77",
        aggregate_version=1,
        correlation_id="cid-alert-3",
        producer="iam-management-api",
        payload=SessionRevokedPayload(
            user_id="user-77",
            session_id="sess-77",
            revoke_all=True,
            reason="impossible_travel",
        ),
    )
    await consumer.handle_envelope(susp_sess_event)

    # 4. Repeated auth failures (>= 5 within window)
    async with audit_app.state.session_factory() as session:
        for i in range(5):
            await append_audit_event(
                session,
                AuditEventIngestRequest(
                    actor_id="attacker-1",
                    actor_type="user",
                    resource="auth",
                    action="login_failed",
                    result="failure",
                    reason="invalid_credentials",
                    correlation_id=f"cid-fail-{i}",
                    source_ip="203.0.113.10",
                ),
            )

        logs = list((await session.execute(select(AuditLog))).scalars().all())
        alerts = list((await session.execute(select(SecurityAlert))).scalars().all())

    # 3 RabbitMQ events (deduped) + 5 auth failures = 8 audit logs
    assert len(logs) == 8
    alert_types = {a.alert_type for a in alerts}
    assert "token_reuse" in alert_types
    assert "privileged_role_change" in alert_types
    assert "suspicious_session" in alert_types
    assert "repeated_auth_failure" in alert_types
