"""Pydantic v2 request and response schemas for audit-service."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class AuditEventIngestRequest(BaseModel):
    """Internal ingestion payload for recording an audit log entry."""

    model_config = ConfigDict(extra="forbid")

    event_id: str | None = Field(default=None, min_length=1, max_length=128)
    actor_id: str | None = Field(default=None, max_length=255)
    actor_type: str = Field(default="service", min_length=1, max_length=64)
    target_id: str | None = Field(default=None, max_length=255)
    application: str | None = Field(default=None, max_length=128)
    organization_id: str | None = Field(default=None, max_length=255)
    resource: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    result: Literal["success", "failure", "denied", "error", "unknown"] = "success"
    reason: str | None = None
    correlation_id: str = Field(min_length=1, max_length=128)
    source_ip: str | None = Field(default=None, max_length=64)
    user_agent: str | None = Field(default=None, max_length=512)
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime | None = None


class AuditLogResponse(BaseModel):
    """Serialized immutable audit log entry."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    sequence_number: int
    event_id: str
    actor_id: str | None
    actor_type: str
    target_id: str | None
    application: str | None
    organization_id: str | None
    resource: str
    action: str
    result: str
    reason: str | None
    correlation_id: str
    source_ip: str | None
    user_agent: str | None
    safe_metadata: dict[str, Any]
    previous_hash: str
    payload_hash: str
    created_at: datetime


class AuditLogIngestResponse(BaseModel):
    """Response after ingesting an audit event."""

    status: Literal["recorded", "duplicate"]
    log: AuditLogResponse
    alert_generated: bool = False
    alert_id: UUID | None = None


class PaginatedAuditLogsResponse(BaseModel):
    """Paginated audit log query response."""

    items: list[AuditLogResponse]
    total: int
    page: int
    page_size: int
    has_next: bool


class ChainVerificationResponse(BaseModel):
    """Result of verifying the cryptographic hash chain of audit_logs."""

    valid: bool
    checked_count: int
    first_sequence: int | None = None
    last_sequence: int | None = None
    head_hash: str | None = None
    first_broken_sequence: int | None = None
    first_broken_id: UUID | None = None
    broken_reason: str | None = None


class SecurityAlertResponse(BaseModel):
    """Serialized security alert record."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    alert_type: str
    severity: str
    status: str
    title: str
    description: str | None
    subject_id: str | None
    actor_id: str | None
    organization_id: str | None
    correlation_id: str | None
    audit_log_id: UUID | None
    source_event_id: str | None
    alert_metadata: dict[str, Any]
    acknowledger: str | None
    acknowledged_at: datetime | None
    resolution_note: str | None
    resolved_at: datetime | None
    created_at: datetime
    updated_at: datetime


class PaginatedSecurityAlertsResponse(BaseModel):
    """Paginated security alert list response."""

    items: list[SecurityAlertResponse]
    total: int
    page: int
    page_size: int
    has_next: bool


class SecurityAlertUpdateRequest(BaseModel):
    """Payload for acknowledging, investigating, resolving, or dismissing an alert."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["acknowledged", "investigating", "resolved", "dismissed"]
    resolution_note: str | None = Field(default=None, max_length=2000)
