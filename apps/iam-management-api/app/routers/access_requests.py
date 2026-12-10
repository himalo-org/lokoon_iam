"""Temporary/JIT access request & separation-of-duties approval workflows."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, status
from lokoon_auth import AuthenticatedPrincipal
from lokoon_events import IamEventType, RoleMembershipPayload
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.clients.idp_admin import IdpAdminProtocol
from app.core.database import get_db
from app.core.deps import get_idp_admin
from app.core.exceptions import ConflictError, NotFoundError, SeparationOfDutiesError
from app.core.security import (
    enforce_scoped_role_assignment_boundary,
    enforce_step_up_mfa,
    get_caller_accessible_org_ids,
    get_caller_uuid,
    is_platform_admin,
    require_iam_permissions,
)
from app.models.iam import AccessRequest, Role, ScopedAssignment
from app.schemas.iam import (
    AccessRequestCreate,
    AccessRequestDecision,
    AccessRequestResponse,
)
from app.services import token_roles
from app.services.outbox_service import enqueue_outbox_event

router = APIRouter(prefix="/api/v1/access-requests", tags=["access-requests"])


@router.get("", response_model=list[AccessRequestResponse])
async def list_access_requests(
    status_filter: str | None = None,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:access_requests:read")),
    session: AsyncSession = Depends(get_db),
) -> list[AccessRequest]:
    stmt = select(AccessRequest).order_by(AccessRequest.created_at.desc())
    if not is_platform_admin(principal, read_only=True):
        org_ids = [str(oid) for oid in await get_caller_accessible_org_ids(principal, session)]
        if not org_ids:
            return []
        stmt = stmt.where(
            AccessRequest.scope_type == "organization",
            AccessRequest.scope_id.in_(org_ids),
        )
    if status_filter:
        stmt = stmt.where(AccessRequest.status == status_filter)
    return list((await session.execute(stmt)).scalars())


@router.post("", response_model=AccessRequestResponse, status_code=status.HTTP_201_CREATED)
async def create_access_request(
    body: AccessRequestCreate,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:access_requests:create")),
    session: AsyncSession = Depends(get_db),
) -> AccessRequest:
    role = (await session.execute(select(Role).where(Role.id == body.role_id))).scalar_one_or_none()
    if role is None:
        raise NotFoundError(f"Role {body.role_id} not found")

    await enforce_scoped_role_assignment_boundary(
        principal, role, body.scope_type, body.scope_id, session, check_escalation=False
    )

    requester_id = get_caller_uuid(principal)
    req = AccessRequest(
        requester_id=requester_id,
        target_user_id=body.target_user_id,
        role_id=role.id,
        scope_type=body.scope_type,
        scope_id=body.scope_id,
        justification=body.justification,
        duration_minutes=body.duration_minutes,
        status="pending",
    )
    session.add(req)
    await session.commit()
    await session.refresh(req)
    return req


@router.post("/{request_id}/decide", response_model=AccessRequestResponse)
async def decide_access_request(
    request_id: uuid.UUID,
    body: AccessRequestDecision,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:access_requests:approve")),
    session: AsyncSession = Depends(get_db),
    idp: IdpAdminProtocol = Depends(get_idp_admin),
) -> AccessRequest:
    enforce_step_up_mfa(principal)
    req = (
        await session.execute(select(AccessRequest).where(AccessRequest.id == request_id))
    ).scalar_one_or_none()
    if req is None:
        raise NotFoundError(f"Access request {request_id} not found")
    if req.status != "pending":
        raise ConflictError(f"Access request is already in status '{req.status}'")

    approver_id = get_caller_uuid(principal)
    if approver_id == req.requester_id or approver_id == req.target_user_id:
        raise SeparationOfDutiesError(
            "Separation-of-duties violation: approver cannot be the requester or target user"
        )

    role = (await session.execute(select(Role).where(Role.id == req.role_id))).scalar_one()
    await enforce_scoped_role_assignment_boundary(
        principal, role, req.scope_type, req.scope_id, session, check_escalation=True
    )

    now = datetime.now(UTC)
    req.approver_id = approver_id
    req.decision_reason = body.reason
    req.decided_at = now
    req.status = body.decision

    if body.decision == "approved":
        expires_at = now + timedelta(minutes=req.duration_minutes)
        req.expires_at = expires_at
        assignment = ScopedAssignment(
            user_id=req.target_user_id,
            role_id=req.role_id,
            scope_type=req.scope_type,
            scope_id=req.scope_id,
            expires_at=expires_at,
            granted_by=approver_id,
            reason=f"JIT approval {req.id}: {req.justification}",
        )
        session.add(assignment)
        await session.flush()
        # Into tokens now; the expiry sweep takes it out again at expires_at.
        await token_roles.grant(session, idp, req.target_user_id, role, req.scope_type)
        scope, client_id = await token_roles.event_scope(session, role, req.scope_type)

        await enqueue_outbox_event(
            session,
            event_type=IamEventType.ROLE_ASSIGNED,
            aggregate_type="access_request",
            aggregate_id=str(req.id),
            aggregate_version=req.version,
            payload=RoleMembershipPayload(
                role_id=str(role.id),
                role_name=role.name,
                subject_id=str(req.target_user_id),
                scope=scope,
                client_id=client_id,
                organization_id=req.scope_id if req.scope_type == "organization" else None,
                actor_id=str(approver_id),
            ),
        )

    await session.commit()
    await session.refresh(req)
    return req
