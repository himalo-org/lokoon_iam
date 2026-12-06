"""Account migration mappings and privacy request tracking endpoints."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, status
from lokoon_auth import AuthenticatedPrincipal
from lokoon_events import IamEventType, UserDeletedPayload, UserMergedPayload
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.exceptions import ConflictError, NotFoundError, ValidationError
from app.core.security import (
    enforce_step_up_mfa,
    get_caller_uuid,
    require_iam_permissions,
)
from app.models.iam import AccountMigrationMapping, PrivacyRequest
from app.schemas.iam import (
    MigrationMappingCreate,
    MigrationMappingResponse,
    PrivacyRequestCreate,
    PrivacyRequestDecision,
    PrivacyRequestResponse,
)
from app.services.outbox_service import enqueue_outbox_event

router = APIRouter(prefix="/api/v1", tags=["migrations-privacy"])


@router.get("/migrations", response_model=list[MigrationMappingResponse])
async def list_migration_mappings(
    source_system: str | None = None,
    migration_state: str | None = None,
    _principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:migrations:read")),
    session: AsyncSession = Depends(get_db),
) -> list[AccountMigrationMapping]:
    stmt = select(AccountMigrationMapping).order_by(AccountMigrationMapping.created_at.desc())
    if source_system:
        stmt = stmt.where(AccountMigrationMapping.source_system == source_system)
    if migration_state:
        stmt = stmt.where(AccountMigrationMapping.migration_state == migration_state)
    return list((await session.execute(stmt)).scalars())


@router.post("/migrations", response_model=MigrationMappingResponse, status_code=status.HTTP_201_CREATED)
async def upsert_migration_mapping(
    body: MigrationMappingCreate,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:migrations:write")),
    session: AsyncSession = Depends(get_db),
) -> AccountMigrationMapping:
    if body.migration_state == "completed" and body.verification_status == "unverified":
        raise ValidationError(
            "Verified email or identity is required before completing account migration/merge"
        )

    existing = (
        await session.execute(
            select(AccountMigrationMapping).where(
                AccountMigrationMapping.source_system == body.source_system,
                AccountMigrationMapping.source_user_id == body.source_user_id,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise ConflictError(
            f"Migration mapping for {body.source_system}:{body.source_user_id} already exists"
        )

    mapping = AccountMigrationMapping(
        **body.model_dump(),
        migrated_at=datetime.now(UTC) if body.migration_state == "completed" else None,
    )
    session.add(mapping)
    await session.flush()

    if body.migration_state == "completed":
        await enqueue_outbox_event(
            session,
            event_type=IamEventType.USER_MERGED,
            aggregate_type="account_migration",
            aggregate_id=str(body.global_user_id),
            aggregate_version=mapping.version,
            payload=UserMergedPayload(
                surviving_user_id=str(body.global_user_id),
                merged_source_user_id=f"{body.source_system}:{body.source_user_id}",
                merged_by=str(get_caller_uuid(principal)),
            ),
        )
    await session.commit()
    await session.refresh(mapping)
    return mapping


@router.get("/privacy-requests", response_model=list[PrivacyRequestResponse])
async def list_privacy_requests(
    user_id: uuid.UUID | None = None,
    _principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:privacy:read")),
    session: AsyncSession = Depends(get_db),
) -> list[PrivacyRequest]:
    stmt = select(PrivacyRequest).order_by(PrivacyRequest.created_at.desc())
    if user_id is not None:
        stmt = stmt.where(PrivacyRequest.user_id == user_id)
    return list((await session.execute(stmt)).scalars())


@router.post("/privacy-requests", response_model=PrivacyRequestResponse, status_code=status.HTTP_201_CREATED)
async def create_privacy_request(
    body: PrivacyRequestCreate,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:privacy:write")),
    session: AsyncSession = Depends(get_db),
) -> PrivacyRequest:
    req = PrivacyRequest(
        user_id=body.user_id,
        request_type=body.request_type,
        status="pending",
        requested_by=get_caller_uuid(principal),
        reason=body.reason,
    )
    session.add(req)
    await session.commit()
    await session.refresh(req)
    return req


@router.post("/privacy-requests/{request_id}/complete", response_model=PrivacyRequestResponse)
async def decide_privacy_request(
    request_id: uuid.UUID,
    body: PrivacyRequestDecision,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:privacy:write")),
    session: AsyncSession = Depends(get_db),
) -> PrivacyRequest:
    enforce_step_up_mfa(principal)
    req = (
        await session.execute(select(PrivacyRequest).where(PrivacyRequest.id == request_id))
    ).scalar_one_or_none()
    if req is None:
        raise NotFoundError(f"Privacy request {request_id} not found")

    caller_id = get_caller_uuid(principal)
    req.status = body.status
    req.approved_by = caller_id
    if body.export_location is not None:
        req.export_location = body.export_location
    if body.status == "completed":
        req.completed_at = datetime.now(UTC)

    await session.flush()
    if body.status == "completed" and req.request_type in {"delete", "anonymize"}:
        await enqueue_outbox_event(
            session,
            event_type=IamEventType.USER_DELETED,
            aggregate_type="privacy_request",
            aggregate_id=str(req.user_id),
            aggregate_version=req.version,
            payload=UserDeletedPayload(
                user_id=str(req.user_id),
                deletion_mode=req.request_type,
                requested_by=str(caller_id),
            ),
        )
    await session.commit()
    await session.refresh(req)
    return req
