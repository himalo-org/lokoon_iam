"""Database repository for immutable audit logs, hash-chain verification, and security alerts."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import Select, and_, func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from audit_service.hashchain import GENESIS_HASH, compute_payload_hash, compute_record_hash
from audit_service.metrics import (
    AUDIT_EVENTS_DUPLICATE,
    AUDIT_EVENTS_RECORDED,
    CHAIN_VERIFICATIONS,
    SECURITY_ALERTS_CREATED,
)
from audit_service.models import AuditLog, ProcessedEvent, SecurityAlert
from audit_service.schemas import (
    AuditEventIngestRequest,
    ChainVerificationResponse,
    SecurityAlertUpdateRequest,
)
from audit_service.scrubber import scrub_metadata, scrub_string

ADVISORY_LOCK_KEY = 782419301

PRIVILEGED_ROLES: frozenset[str] = frozenset(
    {
        "super_admin",
        "platform_admin",
        "security_admin",
        "iam_admin",
        "auditor",
        "organization.owner",
        "organization.admin",
        "events.admin",
        "places.admin",
    }
)

SUSPICIOUS_REASONS: frozenset[str] = frozenset(
    {
        "token_reuse",
        "refresh_token_reuse",
        "suspicious_session",
        "compromised",
        "impossible_travel",
        "anomaly",
        "brute_force",
        "cloned_authenticator",
    }
)


@dataclass(frozen=True)
class AuditLogFilter:
    actor_id: str | None = None
    target_id: str | None = None
    application: str | None = None
    organization_id: str | None = None
    resource: str | None = None
    action: str | None = None
    result: str | None = None
    correlation_id: str | None = None
    q: str | None = None
    start_time: datetime | None = None
    end_time: datetime | None = None


@dataclass(frozen=True)
class IngestOutcome:
    log: AuditLog
    duplicate: bool
    alert: SecurityAlert | None = None


def _ensure_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(UTC)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


async def _acquire_chain_lock(session: AsyncSession) -> None:
    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        await session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": ADVISORY_LOCK_KEY})


def _apply_log_filters(stmt: Select[tuple[AuditLog]], filters: AuditLogFilter) -> Select[tuple[AuditLog]]:
    conditions = []
    if filters.actor_id:
        conditions.append(AuditLog.actor_id == filters.actor_id)
    if filters.target_id:
        conditions.append(AuditLog.target_id == filters.target_id)
    if filters.application:
        conditions.append(AuditLog.application == filters.application)
    if filters.organization_id:
        conditions.append(AuditLog.organization_id == filters.organization_id)
    if filters.resource:
        conditions.append(AuditLog.resource == filters.resource)
    if filters.action:
        conditions.append(AuditLog.action == filters.action)
    if filters.result:
        conditions.append(AuditLog.result == filters.result)
    if filters.correlation_id:
        conditions.append(AuditLog.correlation_id == filters.correlation_id)
    if filters.start_time:
        conditions.append(AuditLog.created_at >= _ensure_utc(filters.start_time))
    if filters.end_time:
        conditions.append(AuditLog.created_at <= _ensure_utc(filters.end_time))
    if filters.q:
        pattern = f"%{filters.q.strip()}%"
        conditions.append(
            or_(
                AuditLog.actor_id.ilike(pattern),
                AuditLog.target_id.ilike(pattern),
                AuditLog.resource.ilike(pattern),
                AuditLog.action.ilike(pattern),
                AuditLog.reason.ilike(pattern),
                AuditLog.correlation_id.ilike(pattern),
            )
        )
    if conditions:
        stmt = stmt.where(and_(*conditions))
    return stmt


async def append_audit_event(
    session: AsyncSession,
    event: AuditEventIngestRequest,
    *,
    source: str = "api",
    auth_failure_threshold: int = 5,
    auth_failure_window_seconds: int = 300,
    record_processed_event_type: str | None = None,
) -> IngestOutcome:
    """Scrub, hash-chain, persist an immutable AuditLog, and evaluate security alert rules."""
    event_id = event.event_id or str(uuid4())

    existing_stmt = select(AuditLog).where(AuditLog.event_id == event_id)
    existing = (await session.execute(existing_stmt)).scalar_one_or_none()
    if existing is not None:
        AUDIT_EVENTS_DUPLICATE.labels(source=source).inc()
        return IngestOutcome(log=existing, duplicate=True, alert=None)

    await _acquire_chain_lock(session)

    # Re-check after acquiring lock to guarantee race-free idempotency
    existing = (await session.execute(existing_stmt)).scalar_one_or_none()
    if existing is not None:
        AUDIT_EVENTS_DUPLICATE.labels(source=source).inc()
        return IngestOutcome(log=existing, duplicate=True, alert=None)

    head_stmt = (
        select(AuditLog.sequence_number, AuditLog.payload_hash)
        .order_by(AuditLog.sequence_number.desc())
        .limit(1)
    )
    head_row = (await session.execute(head_stmt)).first()
    if head_row is None:
        next_sequence = 1
        previous_hash = GENESIS_HASH
    else:
        next_sequence = int(head_row[0]) + 1
        previous_hash = str(head_row[1])

    safe_meta = scrub_metadata(event.metadata)
    clean_reason = scrub_string(event.reason) if event.reason is not None else None
    clean_user_agent = scrub_string(event.user_agent) if event.user_agent is not None else None
    created_at = _ensure_utc(event.created_at)

    payload_hash = compute_payload_hash(
        event_id=event_id,
        actor_id=event.actor_id,
        actor_type=event.actor_type,
        target_id=event.target_id,
        application=event.application,
        organization_id=event.organization_id,
        resource=event.resource,
        action=event.action,
        result=event.result,
        reason=clean_reason,
        correlation_id=event.correlation_id,
        source_ip=event.source_ip,
        user_agent=clean_user_agent,
        safe_metadata=safe_meta,
        previous_hash=previous_hash,
        created_at=created_at,
    )

    audit_log = AuditLog(
        id=uuid4(),
        sequence_number=next_sequence,
        event_id=event_id,
        actor_id=event.actor_id,
        actor_type=event.actor_type,
        target_id=event.target_id,
        application=event.application,
        organization_id=event.organization_id,
        resource=event.resource,
        action=event.action,
        result=event.result,
        reason=clean_reason,
        correlation_id=event.correlation_id,
        source_ip=event.source_ip,
        user_agent=clean_user_agent,
        safe_metadata=safe_meta,
        previous_hash=previous_hash,
        payload_hash=payload_hash,
        created_at=created_at,
    )
    session.add(audit_log)
    await session.flush()

    if record_processed_event_type is not None:
        existing_proc = await session.get(ProcessedEvent, event_id)
        if existing_proc is None:
            session.add(
                ProcessedEvent(
                    event_id=event_id,
                    event_type=record_processed_event_type,
                    consumer_name="audit-service",
                    processed_at=created_at,
                )
            )

    alert = await _evaluate_alert_rules(
        session,
        audit_log,
        auth_failure_threshold=auth_failure_threshold,
        auth_failure_window_seconds=auth_failure_window_seconds,
    )
    await session.commit()
    await session.refresh(audit_log)
    if alert is not None:
        await session.refresh(alert)

    AUDIT_EVENTS_RECORDED.labels(
        source=source,
        resource=audit_log.resource,
        action=audit_log.action,
        result=audit_log.result,
    ).inc()
    return IngestOutcome(log=audit_log, duplicate=False, alert=alert)


async def _evaluate_alert_rules(
    session: AsyncSession,
    log: AuditLog,
    *,
    auth_failure_threshold: int,
    auth_failure_window_seconds: int,
) -> SecurityAlert | None:
    meta = log.safe_metadata or {}
    action_lower = log.action.lower()
    resource_lower = log.resource.lower()
    reason_lower = (log.reason or "").lower()

    # 1. Explicit security alert event
    if action_lower in {"iam.security.alert", "security.alert", "security_alert"} or (
        resource_lower == "security" and "alert" in action_lower
    ):
        severity = str(meta.get("severity", "high")).lower()
        if severity not in {"low", "medium", "high", "critical"}:
            severity = "high"
        alert_type = str(meta.get("category") or meta.get("alert_type") or "security_alert")
        return await _create_alert(
            session,
            log=log,
            alert_type=alert_type,
            severity=severity,
            title=f"Security alert: {alert_type}",
            description=log.reason or f"Security alert event {log.event_id}",
            subject_id=str(meta.get("subject_id") or log.target_id or log.actor_id or "") or None,
            metadata=meta,
        )

    # 2. Privileged role assignment / revocation
    if action_lower in {
        "iam.role.assigned",
        "iam.role.revoked",
        "role.assigned",
        "role.revoked",
        "role_assigned",
        "role_revoked",
    }:
        role_name = str(meta.get("role_name") or "").strip()
        if role_name in PRIVILEGED_ROLES:
            return await _create_alert(
                session,
                log=log,
                alert_type="privileged_role_change",
                severity="high",
                title=f"Privileged role {action_lower}: {role_name}",
                description=f"Privileged role '{role_name}' modified for subject '{log.target_id}'",
                subject_id=log.target_id,
                metadata={"role_name": role_name, **meta},
            )

    # 3. Suspicious session revocation
    if action_lower in {"iam.session.revoked", "session.revoked", "session_revoked"}:
        if reason_lower in SUSPICIOUS_REASONS or bool(meta.get("suspicious")):
            return await _create_alert(
                session,
                log=log,
                alert_type="suspicious_session",
                severity="high",
                title=f"Suspicious session revoked ({log.reason or 'anomaly'})",
                description=f"Session revoked due to {log.reason or 'suspicious activity'}",
                subject_id=log.target_id or log.actor_id,
                metadata=meta,
            )

    # 4. Repeated authentication / MFA failures within sliding window
    is_auth_failure = log.result in {"failure", "denied"} and (
        resource_lower in {"auth", "session", "token", "mfa", "credentials"}
        or any(k in action_lower for k in ("login", "auth", "mfa", "token"))
    )
    if is_auth_failure and (log.actor_id or log.source_ip):
        window_start = _ensure_utc(log.created_at) - timedelta(seconds=auth_failure_window_seconds)
        subject_conditions = []
        if log.actor_id:
            subject_conditions.append(AuditLog.actor_id == log.actor_id)
        if log.source_ip:
            subject_conditions.append(AuditLog.source_ip == log.source_ip)

        count_stmt = select(func.count(AuditLog.id)).where(
            AuditLog.result.in_(("failure", "denied")),
            AuditLog.created_at >= window_start,
            or_(*subject_conditions),
        )
        failure_count = int((await session.execute(count_stmt)).scalar_one() or 0)
        if failure_count >= auth_failure_threshold:
            open_alert_stmt = (
                select(SecurityAlert.id)
                .where(
                    SecurityAlert.alert_type == "repeated_auth_failure",
                    SecurityAlert.status == "open",
                    SecurityAlert.created_at >= window_start,
                    SecurityAlert.subject_id == (log.actor_id or log.source_ip),
                )
                .limit(1)
            )
            existing_open = (await session.execute(open_alert_stmt)).scalar_one_or_none()
            if existing_open is None:
                return await _create_alert(
                    session,
                    log=log,
                    alert_type="repeated_auth_failure",
                    severity="high",
                    title=f"Repeated authentication failures ({failure_count} attempts)",
                    description=(
                        f"Detected {failure_count} failed auth attempts within "
                        f"{auth_failure_window_seconds}s"
                    ),
                    subject_id=log.actor_id or log.source_ip,
                    metadata={
                        "failure_count": failure_count,
                        "window_seconds": auth_failure_window_seconds,
                        "source_ip": log.source_ip,
                    },
                )

    return None


async def _create_alert(
    session: AsyncSession,
    *,
    log: AuditLog,
    alert_type: str,
    severity: str,
    title: str,
    description: str,
    subject_id: str | None,
    metadata: dict[str, Any],
) -> SecurityAlert:
    now = _ensure_utc(log.created_at)
    alert = SecurityAlert(
        id=uuid4(),
        alert_type=alert_type,
        severity=severity,
        status="open",
        title=title[:255],
        description=description,
        subject_id=subject_id,
        actor_id=log.actor_id,
        organization_id=log.organization_id,
        correlation_id=log.correlation_id,
        audit_log_id=log.id,
        source_event_id=log.event_id,
        alert_metadata=scrub_metadata(metadata),
        created_at=now,
        updated_at=now,
    )
    session.add(alert)
    SECURITY_ALERTS_CREATED.labels(alert_type=alert_type, severity=severity).inc()
    return alert


async def query_audit_logs(
    session: AsyncSession,
    filters: AuditLogFilter,
    *,
    page: int = 1,
    page_size: int = 50,
) -> tuple[list[AuditLog], int]:
    """Query audit logs with filtering and pagination."""
    base_stmt = _apply_log_filters(select(AuditLog), filters)
    count_stmt = select(func.count()).select_from(base_stmt.subquery())
    total = int((await session.execute(count_stmt)).scalar_one() or 0)

    offset = (page - 1) * page_size
    items_stmt = base_stmt.order_by(AuditLog.sequence_number.desc()).offset(offset).limit(page_size)
    rows = list((await session.execute(items_stmt)).scalars().all())
    return rows, total


async def fetch_logs_for_export(
    session: AsyncSession,
    filters: AuditLogFilter,
    *,
    limit: int = 10000,
) -> list[AuditLog]:
    """Fetch filtered audit logs ordered chronologically for CSV/JSON export."""
    stmt = _apply_log_filters(select(AuditLog), filters)
    stmt = stmt.order_by(AuditLog.sequence_number.asc()).limit(limit)
    return list((await session.execute(stmt)).scalars().all())


async def verify_hash_chain(
    session: AsyncSession,
    *,
    from_sequence: int | None = None,
    to_sequence: int | None = None,
) -> ChainVerificationResponse:
    """Verify hash-chain linkage and payload_hash integrity across audit_logs."""
    stmt = select(AuditLog).order_by(AuditLog.sequence_number.asc())
    if from_sequence is not None:
        stmt = stmt.where(AuditLog.sequence_number >= from_sequence)
    if to_sequence is not None:
        stmt = stmt.where(AuditLog.sequence_number <= to_sequence)

    rows = list((await session.execute(stmt)).scalars().all())
    if not rows:
        CHAIN_VERIFICATIONS.labels(valid="true").inc()
        return ChainVerificationResponse(valid=True, checked_count=0)

    if from_sequence is not None and from_sequence > 1:
        prev_row = (
            await session.execute(
                select(AuditLog).where(AuditLog.sequence_number == from_sequence - 1)
            )
        ).scalar_one_or_none()
        if prev_row is None:
            CHAIN_VERIFICATIONS.labels(valid="false").inc()
            return ChainVerificationResponse(
                valid=False,
                checked_count=0,
                first_sequence=rows[0].sequence_number,
                first_broken_sequence=rows[0].sequence_number,
                first_broken_id=rows[0].id,
                broken_reason=f"Missing predecessor sequence {from_sequence - 1}",
            )
        expected_prev_hash = prev_row.payload_hash
        expected_seq = from_sequence
    else:
        expected_prev_hash = GENESIS_HASH
        expected_seq = 1

    checked = 0
    for row in rows:
        checked += 1
        if row.sequence_number != expected_seq:
            CHAIN_VERIFICATIONS.labels(valid="false").inc()
            return ChainVerificationResponse(
                valid=False,
                checked_count=checked,
                first_sequence=rows[0].sequence_number,
                last_sequence=row.sequence_number,
                head_hash=row.payload_hash,
                first_broken_sequence=row.sequence_number,
                first_broken_id=row.id,
                broken_reason=(
                    f"Sequence gap detected: expected {expected_seq}, got {row.sequence_number}"
                ),
            )
        if row.previous_hash != expected_prev_hash:
            CHAIN_VERIFICATIONS.labels(valid="false").inc()
            return ChainVerificationResponse(
                valid=False,
                checked_count=checked,
                first_sequence=rows[0].sequence_number,
                last_sequence=row.sequence_number,
                head_hash=row.payload_hash,
                first_broken_sequence=row.sequence_number,
                first_broken_id=row.id,
                broken_reason="previous_hash mismatch against predecessor payload_hash",
            )
        recomputed = compute_record_hash(row)
        if recomputed != row.payload_hash:
            CHAIN_VERIFICATIONS.labels(valid="false").inc()
            return ChainVerificationResponse(
                valid=False,
                checked_count=checked,
                first_sequence=rows[0].sequence_number,
                last_sequence=row.sequence_number,
                head_hash=row.payload_hash,
                first_broken_sequence=row.sequence_number,
                first_broken_id=row.id,
                broken_reason="payload_hash mismatch: record content tampered",
            )
        expected_prev_hash = row.payload_hash
        expected_seq += 1

    CHAIN_VERIFICATIONS.labels(valid="true").inc()
    return ChainVerificationResponse(
        valid=True,
        checked_count=checked,
        first_sequence=rows[0].sequence_number,
        last_sequence=rows[-1].sequence_number,
        head_hash=rows[-1].payload_hash,
    )


async def list_security_alerts(
    session: AsyncSession,
    *,
    status: str | None = None,
    severity: str | None = None,
    alert_type: str | None = None,
    subject_id: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> tuple[list[SecurityAlert], int]:
    """Query security alerts with filtering and pagination."""
    stmt = select(SecurityAlert)
    conditions = []
    if status:
        conditions.append(SecurityAlert.status == status)
    if severity:
        conditions.append(SecurityAlert.severity == severity)
    if alert_type:
        conditions.append(SecurityAlert.alert_type == alert_type)
    if subject_id:
        conditions.append(SecurityAlert.subject_id == subject_id)
    if conditions:
        stmt = stmt.where(and_(*conditions))

    count_stmt = select(func.count()).select_from(stmt.subquery())
    total = int((await session.execute(count_stmt)).scalar_one() or 0)

    offset = (page - 1) * page_size
    rows = list(
        (
            await session.execute(
                stmt.order_by(SecurityAlert.created_at.desc()).offset(offset).limit(page_size)
            )
        )
        .scalars()
        .all()
    )
    return rows, total


async def update_security_alert(
    session: AsyncSession,
    alert_id: UUID,
    update: SecurityAlertUpdateRequest,
    *,
    actor: str,
) -> SecurityAlert | None:
    """Update status/acknowledger/resolution on a security alert."""
    alert = await session.get(SecurityAlert, alert_id)
    if alert is None:
        return None

    now = datetime.now(UTC)
    alert.status = update.status
    alert.updated_at = now
    if update.status in {"acknowledged", "investigating"} and alert.acknowledger is None:
        alert.acknowledger = actor
        alert.acknowledged_at = now
    if update.status in {"resolved", "dismissed"}:
        if alert.acknowledger is None:
            alert.acknowledger = actor
            alert.acknowledged_at = now
        alert.resolved_at = now
    if update.resolution_note is not None:
        alert.resolution_note = scrub_string(update.resolution_note)

    await session.commit()
    await session.refresh(alert)
    return alert
