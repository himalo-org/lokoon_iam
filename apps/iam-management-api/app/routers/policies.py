"""ABAC/ReBAC access policies CRUD and policy simulation endpoint."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, status
from lokoon_auth import AuthenticatedPrincipal
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import assert_expected_version
from app.core.exceptions import ConflictError, NotFoundError
from app.core.observability import POLICY_EVALUATIONS_TOTAL
from app.core.security import (
    enforce_step_up_mfa,
    get_caller_uuid,
    require_iam_permissions,
)
from app.models.iam import AccessPolicy
from app.schemas.iam import (
    AccessPolicyCreate,
    AccessPolicyResponse,
    AccessPolicyUpdate,
    PolicySimulationRequest,
    PolicySimulationResponse,
)
from app.services.policy_engine import SimulationContext, evaluate_policies
from app.services.rbac_service import calculate_effective_permissions

router = APIRouter(prefix="/api/v1/policies", tags=["policies"])


@router.get("", response_model=list[AccessPolicyResponse])
async def list_policies(
    enabled: bool | None = None,
    _principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:policies:read")),
    session: AsyncSession = Depends(get_db),
) -> list[AccessPolicy]:
    stmt = select(AccessPolicy).order_by(AccessPolicy.priority.asc(), AccessPolicy.name.asc())
    if enabled is not None:
        stmt = stmt.where(AccessPolicy.enabled.is_(enabled))
    return list((await session.execute(stmt)).scalars())


@router.post("", response_model=AccessPolicyResponse, status_code=status.HTTP_201_CREATED)
async def create_policy(
    body: AccessPolicyCreate,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:policies:write")),
    session: AsyncSession = Depends(get_db),
) -> AccessPolicy:
    enforce_step_up_mfa(principal)
    existing = (
        await session.execute(select(AccessPolicy).where(AccessPolicy.name == body.name))
    ).scalar_one_or_none()
    if existing is not None:
        raise ConflictError(f"Access policy '{body.name}' already exists")

    policy = AccessPolicy(
        **body.model_dump(),
        created_by=get_caller_uuid(principal),
    )
    session.add(policy)
    await session.commit()
    await session.refresh(policy)
    return policy


@router.patch("/{policy_id}", response_model=AccessPolicyResponse)
async def update_policy(
    policy_id: uuid.UUID,
    body: AccessPolicyUpdate,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:policies:write")),
    session: AsyncSession = Depends(get_db),
) -> AccessPolicy:
    enforce_step_up_mfa(principal)
    policy = (
        await session.execute(select(AccessPolicy).where(AccessPolicy.id == policy_id))
    ).scalar_one_or_none()
    if policy is None:
        raise NotFoundError(f"Access policy {policy_id} not found")
    assert_expected_version(policy, body.version)

    for k, v in body.model_dump(exclude_unset=True, exclude={"version"}).items():
        setattr(policy, k, v)
    await session.commit()
    await session.refresh(policy)
    return policy


@router.post("/simulate", response_model=PolicySimulationResponse)
async def simulate_policy(
    body: PolicySimulationRequest,
    _principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:policies:simulate")),
    session: AsyncSession = Depends(get_db),
) -> PolicySimulationResponse:
    effective_perms: list[str] = []
    if body.include_db_rbac and body.user_id is not None:
        eff = await calculate_effective_permissions(
            session,
            body.user_id,
            organization_id=body.org_id,
            app_id=body.app_id,
            now=body.evaluation_time,
        )
        effective_perms = eff.effective_permissions

    policies = list((await session.execute(select(AccessPolicy).where(AccessPolicy.enabled.is_(True)))).scalars())
    ctx = SimulationContext(
        user_id=str(body.user_id) if body.user_id else None,
        user_roles=body.user_roles,
        user_attrs=body.user_attrs,
        org_id=str(body.org_id) if body.org_id else None,
        org_attrs=body.org_attrs,
        resource=body.resource,
        resource_id=body.resource_id,
        resource_state=body.resource_state,
        resource_attrs=body.resource_attrs,
        owner_id=body.owner_id,
        delegated_to=body.delegated_to,
        action=body.action,
        verified=body.verified,
        amr=body.amr,
        acr=body.acr,
        auth_time=body.auth_time,
        evaluation_time=body.evaluation_time,
        effective_permissions=effective_perms,
    )
    outcome = evaluate_policies(policies, ctx)
    POLICY_EVALUATIONS_TOTAL.labels(decision=outcome.decision).inc()
    return PolicySimulationResponse(
        allowed=outcome.allowed,
        decision=outcome.decision,
        matched_allow_policies=outcome.matched_allow_policies,
        matched_deny_policies=outcome.matched_deny_policies,
        reasons=outcome.reasons,
        effective_permissions=outcome.effective_permissions,
    )
