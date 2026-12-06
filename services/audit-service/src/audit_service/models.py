"""SQLAlchemy ORM models for audit-service."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON,
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from audit_service.db import Base

JSON_VARIANT = JSON().with_variant(JSONB(), "postgresql")


def _utcnow() -> datetime:
    return datetime.now(UTC)


class AuditLog(Base):
    """Immutable append-only hash-chained audit record."""

    __tablename__ = "audit_logs"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    sequence_number: Mapped[int] = mapped_column(BigInteger, unique=True, nullable=False)
    event_id: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    actor_id: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    actor_type: Mapped[str] = mapped_column(String(64), nullable=False, default="system")
    target_id: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    application: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    organization_id: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    resource: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    result: Mapped[str] = mapped_column(String(64), nullable=False, index=True, default="success")
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    safe_metadata: Mapped[dict[str, Any]] = mapped_column(JSON_VARIANT, nullable=False, default=dict)
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )

    __table_args__ = (
        CheckConstraint("sequence_number > 0", name="ck_audit_logs_sequence_positive"),
        CheckConstraint("length(previous_hash) = 64", name="ck_audit_logs_prev_hash_len"),
        CheckConstraint("length(payload_hash) = 64", name="ck_audit_logs_payload_hash_len"),
        CheckConstraint(
            "result IN ('success', 'failure', 'denied', 'error', 'unknown')",
            name="ck_audit_logs_result_valid",
        ),
        Index("ix_audit_logs_resource_action_created", "resource", "action", "created_at"),
        Index("ix_audit_logs_actor_created", "actor_id", "created_at"),
    )


class SecurityAlert(Base):
    """Security alert generated from suspicious IAM activity or security events."""

    __tablename__ = "security_alerts"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    alert_type: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open", index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    subject_id: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    actor_id: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    organization_id: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    correlation_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    audit_log_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("audit_logs.id", ondelete="RESTRICT"), nullable=True
    )
    source_event_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    alert_metadata: Mapped[dict[str, Any]] = mapped_column(JSON_VARIANT, nullable=False, default=dict)
    acknowledger: Mapped[str | None] = mapped_column(String(255), nullable=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    __table_args__ = (
        CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_security_alerts_severity_valid",
        ),
        CheckConstraint(
            "status IN ('open', 'acknowledged', 'investigating', 'resolved', 'dismissed')",
            name="ck_security_alerts_status_valid",
        ),
    )


class ProcessedEvent(Base):
    """Idempotent consumer inbox tracking processed RabbitMQ event IDs."""

    __tablename__ = "processed_events"

    event_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    event_type: Mapped[str] = mapped_column(String(128), nullable=False)
    consumer_name: Mapped[str] = mapped_column(String(128), nullable=False, default="audit-service")
    processed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
