"""Service accounts and credential metadata governance endpoints."""

from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, status
from lokoon_auth import AuthenticatedPrincipal
from lokoon_events import (
    CredentialsChangedPayload,
    IamEventType,
    ServiceAccountRevokedPayload,
)
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.clients.keycloak_admin import KeycloakAdminProtocol
from app.core.database import get_db
from app.core.deps import get_keycloak_admin
from app.core.exceptions import ConflictError, NotFoundError
from app.core.security import (
    enforce_org_resource_access,
    enforce_step_up_mfa,
    enforce_tenant_isolation,
    get_caller_accessible_org_ids,
    get_caller_uuid,
    hash_secret_fingerprint,
    is_platform_admin,
    require_iam_permissions,
)
from app.models.iam import Application, CredentialMetadata, ServiceAccount
from app.schemas.iam import (
    CredentialMetadataResponse,
    SecretRotationRequest,
    SecretRotationResponse,
    ServiceAccountCreate,
    ServiceAccountResponse,
    ServiceAccountRevokeRequest,
)
from app.services.outbox_service import enqueue_outbox_event

router = APIRouter(prefix="/api/v1/service-accounts", tags=["service-accounts"])


@router.get("", response_model=list[ServiceAccountResponse])
async def list_service_accounts(
    organization_id: uuid.UUID | None = None,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:service_accounts:read")),
    session: AsyncSession = Depends(get_db),
) -> list[ServiceAccount]:
    stmt = select(ServiceAccount).order_by(ServiceAccount.client_id.asc())
    if organization_id is not None:
        await enforce_tenant_isolation(principal, organization_id, session, read_only=True)
        stmt = stmt.where(ServiceAccount.organization_id == organization_id)
    elif not is_platform_admin(principal, read_only=True):
        org_ids = await get_caller_accessible_org_ids(principal, session)
        if not org_ids:
            return []
        stmt = stmt.where(ServiceAccount.organization_id.in_(org_ids))
    return list((await session.execute(stmt)).scalars())


@router.post("", response_model=ServiceAccountResponse, status_code=status.HTTP_201_CREATED)
async def create_service_account(
    body: ServiceAccountCreate,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:service_accounts:write")),
    session: AsyncSession = Depends(get_db),
) -> ServiceAccount:
    enforce_step_up_mfa(principal)
    await enforce_org_resource_access(principal, body.organization_id, session)

    app = (
        await session.execute(select(Application).where(Application.id == body.application_id))
    ).scalar_one_or_none()
    if app is None:
        raise NotFoundError(f"Application {body.application_id} not found")

    existing = (
        await session.execute(select(ServiceAccount).where(ServiceAccount.client_id == body.client_id))
    ).scalar_one_or_none()
    if existing is not None:
        raise ConflictError(f"Service account '{body.client_id}' already exists")

    sa_obj = ServiceAccount(
        application_id=app.id,
        client_id=body.client_id,
        name=body.name,
        description=body.description,
        organization_id=body.organization_id,
        allowed_scopes=body.allowed_scopes,
        roles=body.roles,
        created_by=get_caller_uuid(principal),
    )
    session.add(sa_obj)
    await session.commit()
    await session.refresh(sa_obj)
    return sa_obj


@router.get("/{service_account_id}/credentials", response_model=list[CredentialMetadataResponse])
async def list_service_account_credentials(
    service_account_id: uuid.UUID,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:service_accounts:read")),
    session: AsyncSession = Depends(get_db),
) -> list[CredentialMetadata]:
    sa_obj = (
        await session.execute(select(ServiceAccount).where(ServiceAccount.id == service_account_id))
    ).scalar_one_or_none()
    if sa_obj is None:
        raise NotFoundError(f"Service account {service_account_id} not found")
    await enforce_org_resource_access(principal, sa_obj.organization_id, session, read_only=True)

    stmt = (
        select(CredentialMetadata)
        .where(CredentialMetadata.service_account_id == sa_obj.id)
        .order_by(CredentialMetadata.rotation_number.desc())
    )
    return list((await session.execute(stmt)).scalars())


@router.post("/{service_account_id}/rotate-secret", response_model=SecretRotationResponse)
async def rotate_service_account_secret(
    service_account_id: uuid.UUID,
    body: SecretRotationRequest = SecretRotationRequest(),
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:service_accounts:write")),
    session: AsyncSession = Depends(get_db),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> SecretRotationResponse:
    enforce_step_up_mfa(principal)
    sa_obj = (
        await session.execute(select(ServiceAccount).where(ServiceAccount.id == service_account_id))
    ).scalar_one_or_none()
    if sa_obj is None:
        raise NotFoundError(f"Service account {service_account_id} not found")
    await enforce_org_resource_access(principal, sa_obj.organization_id, session)
    if sa_obj.status == "revoked":
        raise ConflictError("Cannot rotate secret for a revoked service account")

    clients = await kc.list_clients(client_id=sa_obj.client_id)
    new_secret: str | None = None
    if clients and clients[0].get("id"):
        rot = await kc.rotate_client_secret(clients[0]["id"])
        new_secret = rot.get("value")
    if not new_secret:
        new_secret = f"lok_sa_{secrets.token_urlsafe(32)}"

    now = datetime.now(UTC)
    expires_at = now + timedelta(days=body.expires_in_days)

    prev_active = (
        await session.execute(
            select(CredentialMetadata)
            .where(
                CredentialMetadata.service_account_id == sa_obj.id,
                CredentialMetadata.status == "active",
            )
            .order_by(CredentialMetadata.rotation_number.desc())
        )
    ).scalar_one_or_none()
    max_rot = (
        await session.execute(
            select(func.coalesce(func.max(CredentialMetadata.rotation_number), 0)).where(
                CredentialMetadata.service_account_id == sa_obj.id
            )
        )
    ).scalar_one()

    if prev_active is not None:
        prev_active.status = "revoked"
        prev_active.revoked_at = now

    prefix, fingerprint = hash_secret_fingerprint(new_secret)
    caller_id = get_caller_uuid(principal)
    cred = CredentialMetadata(
        subject_type="service_account",
        service_account_id=sa_obj.id,
        application_id=sa_obj.application_id,
        key_id=f"{sa_obj.client_id}-sa-v{max_rot + 1}",
        secret_prefix=prefix,
        secret_fingerprint=fingerprint,
        status="active",
        rotation_number=max_rot + 1,
        rotated_from_id=prev_active.id if prev_active else None,
        issued_at=now,
        expires_at=expires_at,
        created_by=caller_id,
    )
    session.add(cred)
    await session.flush()

    await enqueue_outbox_event(
        session,
        event_type=IamEventType.CREDENTIALS_CHANGED,
        aggregate_type="service_account",
        aggregate_id=str(sa_obj.id),
        aggregate_version=sa_obj.version,
        payload=CredentialsChangedPayload(
            user_id=sa_obj.client_id,
            credential_type="service_account_secret",
            action="rotated",
            actor_id=str(caller_id),
        ),
    )
    await session.commit()

    return SecretRotationResponse(
        credential_id=cred.id,
        client_id=sa_obj.client_id,
        secret_prefix=prefix,
        secret_fingerprint=fingerprint,
        rotation_number=cred.rotation_number,
        expires_at=expires_at,
        client_secret=new_secret,
    )


@router.post("/{service_account_id}/revoke", response_model=ServiceAccountResponse)
async def revoke_service_account(
    service_account_id: uuid.UUID,
    body: ServiceAccountRevokeRequest = ServiceAccountRevokeRequest(),
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:service_accounts:write")),
    session: AsyncSession = Depends(get_db),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> ServiceAccount:
    enforce_step_up_mfa(principal)
    sa_obj = (
        await session.execute(select(ServiceAccount).where(ServiceAccount.id == service_account_id))
    ).scalar_one_or_none()
    if sa_obj is None:
        raise NotFoundError(f"Service account {service_account_id} not found")
    await enforce_org_resource_access(principal, sa_obj.organization_id, session)

    now = datetime.now(UTC)
    caller_id = get_caller_uuid(principal)
    sa_obj.status = "revoked"
    sa_obj.revoked_at = now
    sa_obj.revoked_by = caller_id
    sa_obj.revocation_reason = body.reason

    creds = list(
        (
            await session.execute(
                select(CredentialMetadata).where(
                    CredentialMetadata.service_account_id == sa_obj.id,
                    CredentialMetadata.status == "active",
                )
            )
        ).scalars()
    )
    for cred in creds:
        cred.status = "revoked"
        cred.revoked_at = now

    clients = await kc.list_clients(client_id=sa_obj.client_id)
    if clients and clients[0].get("id"):
        await kc.update_client(clients[0]["id"], {"enabled": False})

    await session.flush()
    await enqueue_outbox_event(
        session,
        event_type=IamEventType.SERVICE_ACCOUNT_REVOKED,
        aggregate_type="service_account",
        aggregate_id=str(sa_obj.id),
        aggregate_version=sa_obj.version,
        payload=ServiceAccountRevokedPayload(
            service_account_id=str(sa_obj.id),
            client_id=sa_obj.client_id,
            reason=body.reason,
            revoked_by=str(caller_id),
        ),
    )
    await session.commit()
    await session.refresh(sa_obj)
    return sa_obj
