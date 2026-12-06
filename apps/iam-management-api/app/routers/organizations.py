"""Organizations, memberships, invitations, security policies, and IdP endpoints."""

from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, status
from lokoon_auth import AuthenticatedPrincipal, require_auth
from lokoon_events import (
    IamEventType,
    OrganizationLifecyclePayload,
    OrganizationMemberPayload,
)
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import assert_expected_version
from app.core.exceptions import (
    ConflictError,
    NotFoundError,
    PrivilegeEscalationError,
    ValidationError,
)
from app.core.security import (
    enforce_privilege_escalation_guard,
    enforce_step_up_mfa,
    enforce_tenant_isolation,
    get_caller_uuid,
    hash_invitation_token,
    is_platform_admin,
    require_iam_permissions,
)
from app.models.iam import (
    Organization,
    OrganizationIdentityProvider,
    OrganizationInvitation,
    OrganizationMember,
    OrganizationSecurityPolicy,
    Role,
)
from app.schemas.iam import (
    OrganizationCreate,
    OrganizationIdPResponse,
    OrganizationIdPUpsert,
    OrganizationInvitationCreate,
    OrganizationInvitationCreatedResponse,
    OrganizationInvitationResponse,
    OrganizationMemberResponse,
    OrganizationMemberUpsert,
    OrganizationResponse,
    OrganizationSecurityPolicyResponse,
    OrganizationSecurityPolicyUpsert,
    OrganizationUpdate,
)
from app.services.outbox_service import enqueue_outbox_event

router = APIRouter(prefix="/api/v1/organizations", tags=["organizations"])

_FORBIDDEN_IDP_CONFIG_KEYS = frozenset({"client_secret", "secret", "private_key", "password"})


@router.get("", response_model=list[OrganizationResponse])
async def list_organizations(
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:organizations:read")),
    session: AsyncSession = Depends(get_db),
) -> list[Organization]:
    if is_platform_admin(principal, read_only=True):
        return list((await session.execute(select(Organization).order_by(Organization.name.asc()))).scalars())

    caller_uuid = get_caller_uuid(principal)
    stmt = (
        select(Organization)
        .join(OrganizationMember, OrganizationMember.organization_id == Organization.id)
        .where(
            OrganizationMember.user_id == caller_uuid,
            OrganizationMember.status == "active",
        )
        .order_by(Organization.name.asc())
    )
    return list((await session.execute(stmt)).scalars())


@router.post("", response_model=OrganizationResponse, status_code=status.HTTP_201_CREATED)
async def create_organization(
    body: OrganizationCreate,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:organizations:write")),
    session: AsyncSession = Depends(get_db),
) -> Organization:
    existing = (
        await session.execute(select(Organization).where(Organization.slug == body.slug))
    ).scalar_one_or_none()
    if existing is not None:
        raise ConflictError(f"Organization with slug '{body.slug}' already exists")

    caller_id = get_caller_uuid(principal)
    org = Organization(
        slug=body.slug,
        name=body.name,
        display_name=body.display_name or body.name,
        domain=body.domain,
        settings=body.settings,
        created_by=caller_id,
    )
    session.add(org)
    await session.flush()

    session.add(
        OrganizationMember(
            organization_id=org.id,
            user_id=caller_id,
            status="active",
            roles=["organization.owner"],
            invited_by=caller_id,
        )
    )
    session.add(OrganizationSecurityPolicy(organization_id=org.id))

    await enqueue_outbox_event(
        session,
        event_type=IamEventType.ORGANIZATION_CREATED,
        aggregate_type="organization",
        aggregate_id=str(org.id),
        aggregate_version=org.version,
        payload=OrganizationLifecyclePayload(
            organization_id=str(org.id),
            slug=org.slug,
            name=org.name,
            status=org.status,
            actor_id=str(caller_id),
        ),
    )
    await session.commit()
    await session.refresh(org)
    return org


@router.get("/invitations/mine")
async def list_my_invitations(
    principal: AuthenticatedPrincipal = Depends(require_auth()),
    session: AsyncSession = Depends(get_db),
) -> list[dict[str, object]]:
    """List pending, non-expired organization invitations for the authenticated user's verified email."""
    if not principal.email or not principal.email_verified:
        return []
    now = datetime.now(UTC)
    stmt = (
        select(OrganizationInvitation, Organization)
        .join(Organization, Organization.id == OrganizationInvitation.organization_id)
        .where(
            OrganizationInvitation.email == principal.email.lower(),
            OrganizationInvitation.status == "pending",
            OrganizationInvitation.expires_at > now,
        )
        .order_by(OrganizationInvitation.created_at.desc())
    )
    rows = (await session.execute(stmt)).all()
    return [
        {
            "id": str(inv.id),
            "organization_id": str(inv.organization_id),
            "organization_name": org.name,
            "organization_slug": org.slug,
            "email": inv.email,
            "roles": inv.roles,
            "status": inv.status,
            "expires_at": inv.expires_at.isoformat(),
            "created_at": inv.created_at.isoformat(),
        }
        for inv, org in rows
    ]


@router.post("/invitations/{invitation_id}/accept")
async def accept_my_invitation(
    invitation_id: uuid.UUID,
    principal: AuthenticatedPrincipal = Depends(require_auth()),
    session: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    """Accept a pending organization invitation addressed to the authenticated user's verified email."""
    if not principal.email or not principal.email_verified:
        raise ValidationError("A verified email is required to accept organization invitations")
    inv = (
        await session.execute(
            select(OrganizationInvitation).where(OrganizationInvitation.id == invitation_id)
        )
    ).scalar_one_or_none()
    if inv is None or inv.email != principal.email.lower():
        raise NotFoundError(f"Invitation {invitation_id} not found")
    if inv.status != "pending":
        raise ConflictError(f"Invitation is already '{inv.status}'")
    if inv.expires_at <= datetime.now(UTC):
        inv.status = "expired"
        await session.commit()
        raise ConflictError("Invitation has expired")

    caller_id = get_caller_uuid(principal)
    now = datetime.now(UTC)
    inv.status = "accepted"
    inv.accepted_at = now
    inv.accepted_by = caller_id

    existing_member = (
        await session.execute(
            select(OrganizationMember).where(
                OrganizationMember.organization_id == inv.organization_id,
                OrganizationMember.user_id == caller_id,
            )
        )
    ).scalar_one_or_none()
    if existing_member is None:
        member = OrganizationMember(
            organization_id=inv.organization_id,
            user_id=caller_id,
            roles=list(inv.roles),
            status="active",
        )
        session.add(member)
        await session.flush()
    else:
        existing_member.roles = sorted(set(existing_member.roles or []) | set(inv.roles))
        existing_member.status = "active"
        member = existing_member

    await enqueue_outbox_event(
        session,
        event_type=IamEventType.ORGANIZATION_MEMBER_ADDED,
        aggregate_type="organization",
        aggregate_id=str(inv.organization_id),
        aggregate_version=member.version,
        payload=OrganizationMemberPayload(
            organization_id=str(inv.organization_id),
            user_id=str(caller_id),
            roles=list(member.roles),
            actor_id=str(caller_id),
        ),
    )
    await session.commit()
    return {"status": "accepted"}


@router.post("/invitations/{invitation_id}/decline")
async def decline_my_invitation(
    invitation_id: uuid.UUID,
    principal: AuthenticatedPrincipal = Depends(require_auth()),
    session: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    """Decline a pending organization invitation addressed to the authenticated user."""
    if not principal.email or not principal.email_verified:
        raise ValidationError("A verified email is required to decline organization invitations")
    inv = (
        await session.execute(
            select(OrganizationInvitation).where(OrganizationInvitation.id == invitation_id)
        )
    ).scalar_one_or_none()
    if inv is None or inv.email != principal.email.lower():
        raise NotFoundError(f"Invitation {invitation_id} not found")
    if inv.status != "pending":
        raise ConflictError(f"Invitation is already '{inv.status}'")
    inv.status = "revoked"
    inv.revoked_at = datetime.now(UTC)
    await session.commit()
    return {"status": "declined"}


@router.get("/{organization_id}", response_model=OrganizationResponse)
async def get_organization(
    organization_id: uuid.UUID,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:organizations:read")),
    session: AsyncSession = Depends(get_db),
) -> Organization:
    await enforce_tenant_isolation(principal, organization_id, session, read_only=True)
    org = (
        await session.execute(select(Organization).where(Organization.id == organization_id))
    ).scalar_one_or_none()
    if org is None:
        raise NotFoundError(f"Organization {organization_id} not found")
    return org


@router.patch("/{organization_id}", response_model=OrganizationResponse)
async def update_organization(
    organization_id: uuid.UUID,
    body: OrganizationUpdate,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:organizations:write")),
    session: AsyncSession = Depends(get_db),
) -> Organization:
    await enforce_tenant_isolation(principal, organization_id, session)
    org = (
        await session.execute(select(Organization).where(Organization.id == organization_id))
    ).scalar_one_or_none()
    if org is None:
        raise NotFoundError(f"Organization {organization_id} not found")
    assert_expected_version(org, body.version)

    for k, v in body.model_dump(exclude_unset=True, exclude={"version"}).items():
        setattr(org, k, v)
    if body.status == "deleted" and org.deleted_at is None:
        org.deleted_at = datetime.now(UTC)
    await session.flush()

    event_type = (
        IamEventType.ORGANIZATION_SUSPENDED
        if body.status in {"suspended", "deleted"}
        else IamEventType.ORGANIZATION_UPDATED
    )
    await enqueue_outbox_event(
        session,
        event_type=event_type,
        aggregate_type="organization",
        aggregate_id=str(org.id),
        aggregate_version=org.version,
        payload=OrganizationLifecyclePayload(
            organization_id=str(org.id),
            slug=org.slug,
            name=org.name,
            status=org.status,
            actor_id=str(get_caller_uuid(principal)),
        ),
    )
    await session.commit()
    await session.refresh(org)
    return org


@router.get("/{organization_id}/members", response_model=list[OrganizationMemberResponse])
async def list_organization_members(
    organization_id: uuid.UUID,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:organizations:read")),
    session: AsyncSession = Depends(get_db),
) -> list[OrganizationMember]:
    await enforce_tenant_isolation(principal, organization_id, session, read_only=True)
    stmt = select(OrganizationMember).where(OrganizationMember.organization_id == organization_id)
    return list((await session.execute(stmt)).scalars())


async def _validate_org_member_roles(
    principal: AuthenticatedPrincipal,
    organization_id: uuid.UUID,
    role_names: list[str],
    session: AsyncSession,
) -> None:
    if not role_names:
        return
    roles = list(
        (
            await session.execute(
                select(Role).where(
                    Role.name.in_(role_names),
                    Role.scope_type == "organization",
                    (Role.organization_id == organization_id) | (Role.organization_id.is_(None)),
                )
            )
        ).scalars()
    )
    by_name = {r.name: r for r in roles}
    for name in role_names:
        role = by_name.get(name)
        if role is None:
            raise PrivilegeEscalationError(
                f"Role '{name}' is not a valid organization-scoped role for this organization"
            )
        enforce_privilege_escalation_guard(principal, role)


@router.put("/{organization_id}/members", response_model=OrganizationMemberResponse)
async def upsert_organization_member(
    organization_id: uuid.UUID,
    body: OrganizationMemberUpsert,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:organizations:members:write")),
    session: AsyncSession = Depends(get_db),
) -> OrganizationMember:
    enforce_step_up_mfa(principal)
    await enforce_tenant_isolation(principal, organization_id, session)
    org = (
        await session.execute(select(Organization).where(Organization.id == organization_id))
    ).scalar_one_or_none()
    if org is None:
        raise NotFoundError(f"Organization {organization_id} not found")
    await _validate_org_member_roles(principal, organization_id, body.roles, session)

    caller_id = get_caller_uuid(principal)
    member = (
        await session.execute(
            select(OrganizationMember).where(
                OrganizationMember.organization_id == organization_id,
                OrganizationMember.user_id == body.user_id,
            )
        )
    ).scalar_one_or_none()

    if member is None:
        member = OrganizationMember(
            organization_id=organization_id,
            user_id=body.user_id,
            roles=body.roles,
            status=body.status,
            invited_by=caller_id,
        )
        session.add(member)
        event_type = IamEventType.ORGANIZATION_MEMBER_ADDED
    else:
        member.roles = body.roles
        member.status = body.status
        event_type = (
            IamEventType.ORGANIZATION_MEMBER_REMOVED
            if body.status == "removed"
            else IamEventType.ORGANIZATION_MEMBER_ADDED
        )

    await session.flush()
    await enqueue_outbox_event(
        session,
        event_type=event_type,
        aggregate_type="organization",
        aggregate_id=str(organization_id),
        aggregate_version=member.version,
        payload=OrganizationMemberPayload(
            organization_id=str(organization_id),
            user_id=str(body.user_id),
            roles=body.roles,
            actor_id=str(caller_id),
        ),
    )
    await session.commit()
    await session.refresh(member)
    return member


@router.post(
    "/{organization_id}/invitations",
    response_model=OrganizationInvitationCreatedResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_invitation(
    organization_id: uuid.UUID,
    body: OrganizationInvitationCreate,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:organizations:members:write")),
    session: AsyncSession = Depends(get_db),
) -> OrganizationInvitationCreatedResponse:
    await enforce_tenant_isolation(principal, organization_id, session)
    org = (
        await session.execute(select(Organization).where(Organization.id == organization_id))
    ).scalar_one_or_none()
    if org is None:
        raise NotFoundError(f"Organization {organization_id} not found")
    await _validate_org_member_roles(principal, organization_id, body.roles, session)

    raw_token = f"lok_inv_{secrets.token_urlsafe(32)}"
    inv = OrganizationInvitation(
        organization_id=organization_id,
        email=body.email.lower(),
        roles=body.roles,
        token_hash=hash_invitation_token(raw_token),
        invited_by=get_caller_uuid(principal),
        status="pending",
        expires_at=datetime.now(UTC) + timedelta(hours=body.expires_in_hours),
    )
    session.add(inv)
    await session.commit()
    await session.refresh(inv)
    return OrganizationInvitationCreatedResponse(
        id=inv.id,
        organization_id=inv.organization_id,
        email=inv.email,
        roles=inv.roles,
        status=inv.status,
        expires_at=inv.expires_at,
        revoked_at=inv.revoked_at,
        accepted_at=inv.accepted_at,
        created_at=inv.created_at,
        invitation_token=raw_token,
    )


@router.post("/{organization_id}/invitations/{invitation_id}/revoke", response_model=OrganizationInvitationResponse)
async def revoke_invitation(
    organization_id: uuid.UUID,
    invitation_id: uuid.UUID,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:organizations:members:write")),
    session: AsyncSession = Depends(get_db),
) -> OrganizationInvitation:
    await enforce_tenant_isolation(principal, organization_id, session)
    inv = (
        await session.execute(
            select(OrganizationInvitation).where(
                OrganizationInvitation.id == invitation_id,
                OrganizationInvitation.organization_id == organization_id,
            )
        )
    ).scalar_one_or_none()
    if inv is None:
        raise NotFoundError(f"Invitation {invitation_id} not found")
    inv.status = "revoked"
    inv.revoked_at = datetime.now(UTC)
    await session.commit()
    await session.refresh(inv)
    return inv


@router.put("/{organization_id}/security-policy", response_model=OrganizationSecurityPolicyResponse)
async def upsert_security_policy(
    organization_id: uuid.UUID,
    body: OrganizationSecurityPolicyUpsert,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:organizations:security:write")),
    session: AsyncSession = Depends(get_db),
) -> OrganizationSecurityPolicy:
    enforce_step_up_mfa(principal)
    await enforce_tenant_isolation(principal, organization_id, session)
    policy = (
        await session.execute(
            select(OrganizationSecurityPolicy).where(
                OrganizationSecurityPolicy.organization_id == organization_id
            )
        )
    ).scalar_one_or_none()
    if policy is None:
        policy = OrganizationSecurityPolicy(organization_id=organization_id, **body.model_dump())
        session.add(policy)
    else:
        for k, v in body.model_dump().items():
            setattr(policy, k, v)
    await session.commit()
    await session.refresh(policy)
    return policy


@router.put("/{organization_id}/identity-providers", response_model=OrganizationIdPResponse)
async def upsert_organization_idp(
    organization_id: uuid.UUID,
    body: OrganizationIdPUpsert,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:organizations:security:write")),
    session: AsyncSession = Depends(get_db),
) -> OrganizationIdentityProvider:
    enforce_step_up_mfa(principal)
    await enforce_tenant_isolation(principal, organization_id, session)

    for forbidden_key in _FORBIDDEN_IDP_CONFIG_KEYS:
        if forbidden_key in {k.lower() for k in body.config.keys()}:
            raise ValidationError(f"Secret key '{forbidden_key}' must not be stored in IdP metadata config")

    idp = (
        await session.execute(
            select(OrganizationIdentityProvider).where(
                OrganizationIdentityProvider.organization_id == organization_id,
                OrganizationIdentityProvider.alias == body.alias,
            )
        )
    ).scalar_one_or_none()
    if idp is None:
        idp = OrganizationIdentityProvider(organization_id=organization_id, **body.model_dump())
        session.add(idp)
    else:
        for k, v in body.model_dump().items():
            setattr(idp, k, v)
    await session.commit()
    await session.refresh(idp)
    return idp
