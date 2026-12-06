"""FastAPI routes for audit-service."""

from __future__ import annotations

import asyncio
import csv
import io
import json
from collections.abc import AsyncIterator
from datetime import datetime
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import StreamingResponse
from lokoon_auth import (
    AuthenticatedPrincipal,
    InsufficientPermissionsError,
    require_auth,
    require_roles,
)
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from audit_service.config import Settings
from audit_service.repository import (
    AuditLogFilter,
    append_audit_event,
    fetch_logs_for_export,
    list_security_alerts,
    query_audit_logs,
    update_security_alert,
    verify_hash_chain,
)
from audit_service.schemas import (
    AuditEventIngestRequest,
    AuditLogIngestResponse,
    AuditLogResponse,
    ChainVerificationResponse,
    PaginatedAuditLogsResponse,
    PaginatedSecurityAlertsResponse,
    SecurityAlertResponse,
    SecurityAlertUpdateRequest,
)

AUDIT_READ_ROLES = ("auditor", "security_admin", "super_admin")
AUDIT_ALERT_WRITE_ROLES = ("auditor", "security_admin", "super_admin")
AUDIT_INGEST_ROLES = ("auditor", "security_admin", "super_admin", "iam_admin", "iam_service")


async def get_db_session(request: Request) -> AsyncIterator[AsyncSession]:
    session_factory = request.app.state.session_factory
    async with session_factory() as session:
        yield session


def require_audit_ingest(
    principal: AuthenticatedPrincipal = Depends(require_auth()),
) -> AuthenticatedPrincipal:
    """Allow authorized audit/admin roles or internal IAM services with audit:write scope."""
    if principal.has_any_role(*AUDIT_INGEST_ROLES) or principal.has_scope("audit:write"):
        return principal
    raise InsufficientPermissionsError(
        "Caller lacks audit ingestion role or scope",
        details={"required_roles": list(AUDIT_INGEST_ROLES), "required_scope": "audit:write"},
    )


ops_router = APIRouter(tags=["operations"])
audit_router = APIRouter(prefix="/api/v1/audit", tags=["audit"])


@ops_router.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok", "service": "audit-service"}


@ops_router.get("/readyz")
async def readyz(request: Request, response: Response) -> dict[str, object]:
    db_ok = False
    async def _ping() -> None:
        async with request.app.state.session_factory() as session:
            await session.execute(text("SELECT 1"))

    try:
        await asyncio.wait_for(_ping(), timeout=3)
        db_ok = True
    except Exception:
        db_ok = False

    consumer = getattr(request.app.state, "consumer", None)
    settings: Settings = request.app.state.settings
    rmq_ok = True if not settings.rabbitmq_enabled else bool(consumer and consumer.is_connected)

    if not db_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"status": "not_ready", "database": "down", "rabbitmq": "ok" if rmq_ok else "down"}

    return {
        "status": "ready" if rmq_ok else "degraded",
        "database": "ok",
        "rabbitmq": "ok" if rmq_ok else "connecting",
    }


@ops_router.get("/metrics")
async def metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@audit_router.post(
    "/events",
    response_model=AuditLogIngestResponse,
    status_code=status.HTTP_201_CREATED,
)
async def ingest_audit_event(
    payload: AuditEventIngestRequest,
    request: Request,
    response: Response,
    principal: AuthenticatedPrincipal = Depends(require_audit_ingest),
    session: AsyncSession = Depends(get_db_session),
) -> AuditLogIngestResponse:
    settings: Settings = request.app.state.settings
    # Only service credentials may record events on behalf of another actor; a human caller's
    # events are always attributed to that human, so admins cannot forge the audit trail.
    if not (principal.has_scope("audit:write") or principal.has_role("iam_service")):
        payload = payload.model_copy(update={"actor_id": principal.subject, "actor_type": "user"})
    outcome = await append_audit_event(
        session,
        payload,
        source="api",
        auth_failure_threshold=settings.auth_failure_threshold,
        auth_failure_window_seconds=settings.auth_failure_window_seconds,
    )
    if outcome.duplicate:
        response.status_code = status.HTTP_200_OK
    return AuditLogIngestResponse(
        status="duplicate" if outcome.duplicate else "recorded",
        log=AuditLogResponse.model_validate(outcome.log),
        alert_generated=outcome.alert is not None,
        alert_id=outcome.alert.id if outcome.alert is not None else None,
    )


@audit_router.get("/logs", response_model=PaginatedAuditLogsResponse)
async def list_audit_logs(
    actor_id: str | None = None,
    target_id: str | None = None,
    application: str | None = None,
    organization_id: str | None = None,
    resource: str | None = None,
    action: str | None = None,
    result: str | None = None,
    correlation_id: str | None = None,
    q: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    _principal: AuthenticatedPrincipal = Depends(require_roles(*AUDIT_READ_ROLES)),
    session: AsyncSession = Depends(get_db_session),
) -> PaginatedAuditLogsResponse:
    filters = AuditLogFilter(
        actor_id=actor_id,
        target_id=target_id,
        application=application,
        organization_id=organization_id,
        resource=resource,
        action=action,
        result=result,
        correlation_id=correlation_id,
        q=q,
        start_time=start_time,
        end_time=end_time,
    )
    rows, total = await query_audit_logs(session, filters, page=page, page_size=page_size)
    return PaginatedAuditLogsResponse(
        items=[AuditLogResponse.model_validate(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        has_next=(page * page_size) < total,
    )


@audit_router.get("/logs/export")
async def export_audit_logs(
    format: Literal["json", "csv"] = Query(default="json"),
    actor_id: str | None = None,
    target_id: str | None = None,
    application: str | None = None,
    organization_id: str | None = None,
    resource: str | None = None,
    action: str | None = None,
    result: str | None = None,
    correlation_id: str | None = None,
    q: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    limit: int = Query(default=10000, ge=1, le=50000),
    _principal: AuthenticatedPrincipal = Depends(require_roles(*AUDIT_READ_ROLES)),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    filters = AuditLogFilter(
        actor_id=actor_id,
        target_id=target_id,
        application=application,
        organization_id=organization_id,
        resource=resource,
        action=action,
        result=result,
        correlation_id=correlation_id,
        q=q,
        start_time=start_time,
        end_time=end_time,
    )
    rows = await fetch_logs_for_export(session, filters, limit=limit)
    serialized = [AuditLogResponse.model_validate(row).model_dump(mode="json") for row in rows]

    if format == "csv":
        buffer = io.StringIO()
        fieldnames = [
            "id",
            "sequence_number",
            "event_id",
            "actor_id",
            "actor_type",
            "target_id",
            "application",
            "organization_id",
            "resource",
            "action",
            "result",
            "reason",
            "correlation_id",
            "source_ip",
            "user_agent",
            "safe_metadata",
            "previous_hash",
            "payload_hash",
            "created_at",
        ]
        writer = csv.DictWriter(buffer, fieldnames=fieldnames)
        writer.writeheader()
        for item in serialized:
            row_copy = dict(item)
            row_copy["safe_metadata"] = json.dumps(row_copy["safe_metadata"], sort_keys=True)
            writer.writerow(row_copy)
        return StreamingResponse(
            iter([buffer.getvalue()]),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="audit-logs.csv"'},
        )

    return Response(
        content=json.dumps({"count": len(serialized), "items": serialized}, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="audit-logs.json"'},
    )


@audit_router.get("/verify-chain", response_model=ChainVerificationResponse)
async def verify_audit_chain(
    from_sequence: int | None = Query(default=None, ge=1),
    to_sequence: int | None = Query(default=None, ge=1),
    _principal: AuthenticatedPrincipal = Depends(require_roles(*AUDIT_READ_ROLES)),
    session: AsyncSession = Depends(get_db_session),
) -> ChainVerificationResponse:
    if from_sequence is not None and to_sequence is not None and to_sequence < from_sequence:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="to_sequence must be greater than or equal to from_sequence",
        )
    return await verify_hash_chain(session, from_sequence=from_sequence, to_sequence=to_sequence)


@audit_router.get("/alerts", response_model=PaginatedSecurityAlertsResponse)
async def get_security_alerts(
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = None,
    alert_type: str | None = None,
    subject_id: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    _principal: AuthenticatedPrincipal = Depends(require_roles(*AUDIT_READ_ROLES)),
    session: AsyncSession = Depends(get_db_session),
) -> PaginatedSecurityAlertsResponse:
    rows, total = await list_security_alerts(
        session,
        status=status_filter,
        severity=severity,
        alert_type=alert_type,
        subject_id=subject_id,
        page=page,
        page_size=page_size,
    )
    return PaginatedSecurityAlertsResponse(
        items=[SecurityAlertResponse.model_validate(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        has_next=(page * page_size) < total,
    )


@audit_router.patch("/alerts/{alert_id}", response_model=SecurityAlertResponse)
async def patch_security_alert(
    alert_id: UUID,
    payload: SecurityAlertUpdateRequest,
    principal: AuthenticatedPrincipal = Depends(require_roles(*AUDIT_ALERT_WRITE_ROLES)),
    session: AsyncSession = Depends(get_db_session),
) -> SecurityAlertResponse:
    actor = principal.username or principal.subject
    updated = await update_security_alert(session, alert_id, payload, actor=actor)
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Security alert not found")
    return SecurityAlertResponse.model_validate(updated)
