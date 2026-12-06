"""Canonical SHA-256 hash-chain computation and verification for audit_logs."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

GENESIS_HASH = "0" * 64


def normalize_timestamp(ts: datetime) -> str:
    """Normalize a datetime to canonical UTC ISO-8601 string with microseconds."""
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    else:
        ts = ts.astimezone(UTC)
    return ts.isoformat(timespec="microseconds")


def compute_payload_hash(
    *,
    event_id: str,
    actor_id: str | None,
    actor_type: str,
    target_id: str | None,
    application: str | None,
    organization_id: str | None,
    resource: str,
    action: str,
    result: str,
    reason: str | None,
    correlation_id: str,
    source_ip: str | None,
    user_agent: str | None,
    safe_metadata: dict[str, Any],
    previous_hash: str,
    created_at: datetime,
) -> str:
    """Compute deterministic SHA-256 hex digest over canonical audit fields and previous_hash."""
    canonical_payload = {
        "event_id": event_id,
        "actor_id": actor_id,
        "actor_type": actor_type,
        "target_id": target_id,
        "application": application,
        "organization_id": organization_id,
        "resource": resource,
        "action": action,
        "result": result,
        "reason": reason,
        "correlation_id": correlation_id,
        "source_ip": source_ip,
        "user_agent": user_agent,
        "safe_metadata": safe_metadata,
        "previous_hash": previous_hash,
        "created_at": normalize_timestamp(created_at),
    }
    encoded = json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_record_hash(record: Any) -> str:
    """Recompute payload_hash from an AuditLog ORM instance or mapping."""
    return compute_payload_hash(
        event_id=record.event_id,
        actor_id=record.actor_id,
        actor_type=record.actor_type,
        target_id=record.target_id,
        application=record.application,
        organization_id=record.organization_id,
        resource=record.resource,
        action=record.action,
        result=record.result,
        reason=record.reason,
        correlation_id=record.correlation_id,
        source_ip=record.source_ip,
        user_agent=record.user_agent,
        safe_metadata=record.safe_metadata or {},
        previous_hash=record.previous_hash,
        created_at=record.created_at,
    )
