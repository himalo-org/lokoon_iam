"""Application registry and secret rotation metadata endpoints."""

from __future__ import annotations

import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, status
from lokoon_auth import AuthenticatedPrincipal
from lokoon_events import (
    ApplicationLifecyclePayload,
    CredentialsChangedPayload,
    IamEventType,
)
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.clients.keycloak_admin import KeycloakAdminProtocol
from app.core.config import get_settings
from app.core.database import get_db
from app.core.deps import assert_expected_version, get_keycloak_admin
from app.core.exceptions import ConflictError, ForbiddenError, NotFoundError, ValidationError
from app.core.security import (
    enforce_step_up_mfa,
    get_caller_uuid,
    has_permission,
    hash_secret_fingerprint,
    require_iam_permissions,
    trusted_roles,
)
from app.models.iam import Application, CredentialMetadata
from app.schemas.iam import (
    ApplicationCreate,
    ApplicationOidcConfigResponse,
    ApplicationResponse,
    ApplicationUpdate,
    CredentialMetadataResponse,
    SecretRotationRequest,
    SecretRotationResponse,
)
from app.services.outbox_service import enqueue_outbox_event

router = APIRouter(prefix="/api/v1/applications", tags=["applications"])


_KC_SYNC_FIELDS = {"auth_mode", "keycloak_realm", "status", "allowed_redirect_uris", "allowed_origins", "logout_redirect_uris"}
# Apps owned by a product service ("lokoon-<svc>-web|api"); IAM's own apps stay IAM-admin only.
_SERVICE_APP = re.compile(r"lokoon-([a-z]+)-(?:web|api)")
_IAM_OWNED_SERVICES = {"admin", "account", "iam", "user"}
_SERVICE_DELEGATED_FIELDS = {"auth_mode", "keycloak_realm"}


def _kc_client_payload(app: ApplicationCreate | Application) -> dict[str, object]:
    is_public = app.client_type == "public"
    attributes: dict[str, str] = {"pkce.code.challenge.method": "S256"} if is_public else {}
    if app.logout_redirect_uris:
        attributes["post.logout.redirect.uris"] = "##".join(app.logout_redirect_uris)
    return {
        "clientId": app.client_id,
        "name": app.name,
        "description": app.description or "",
        "enabled": True,
        "protocol": "openid-connect",
        "publicClient": is_public,
        "standardFlowEnabled": True,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": not is_public,
        "redirectUris": app.allowed_redirect_uris,
        "webOrigins": app.allowed_origins or ["+"],
        "attributes": attributes,
    }


async def _find_kc_client(kc: KeycloakAdminProtocol, client_id: str, realm: str) -> str | None:
    found = await kc.list_clients(client_id=client_id, realm=realm)
    return str(found[0]["id"]) if found and found[0].get("id") else None


async def _sync_keycloak_client(kc: KeycloakAdminProtocol, app: Application, old_realm: str | None) -> None:
    """Make Keycloak match the registry: one enabled client in the app's realm, disabled elsewhere."""
    # Disable rather than delete so a mode switch can be undone without losing client config.
    if (
        old_realm
        and old_realm != app.keycloak_realm
        and (old_uuid := await _find_kc_client(kc, app.client_id, old_realm))
    ):
        await kc.update_client(old_uuid, {"enabled": False}, realm=old_realm)
    if app.auth_mode == "external_independent" or not app.keycloak_realm:
        return
    realm = app.keycloak_realm
    if app.auth_mode == "isolated_realm":
        await kc.ensure_realm(realm, display_name=f"{app.name} (Isolated Auth)")
    kc_uuid = await _find_kc_client(kc, app.client_id, realm)
    if kc_uuid is None:
        kc_uuid = await kc.create_client(_kc_client_payload(app), realm=realm) or None
    if kc_uuid:
        payload = {
            "enabled": app.status == "active",
            "redirectUris": app.allowed_redirect_uris,
            "webOrigins": app.allowed_origins or ["+"],
        }
        if app.logout_redirect_uris:
            payload["attributes"] = {"post.logout.redirect.uris": "##".join(app.logout_redirect_uris)}
        await kc.update_client(kc_uuid, payload, realm=realm)
    app.keycloak_client_uuid = kc_uuid


def _authorize_application_update(principal: AuthenticatedPrincipal, app: Application, fields: set[str]) -> None:
    """IAM admins may change anything; a service's own admin may only switch its login mode."""
    if has_permission(principal, "iam:applications:write"):
        return
    m = _SERVICE_APP.fullmatch(app.client_id)
    svc = m.group(1) if m and m.group(1) not in _IAM_OWNED_SERVICES else None
    if svc and f"{svc}.admin" in trusted_roles(principal) and fields <= _SERVICE_DELEGATED_FIELDS:
        return
    raise ForbiddenError(
        "Caller may not modify this application",
        details={"required_permissions": ["iam:applications:write"], "or_service_admin_fields": sorted(_SERVICE_DELEGATED_FIELDS)},
    )


@router.get("", response_model=list[ApplicationResponse])
async def list_applications(
    status_filter: str | None = None,
    auth_mode: str | None = None,
    _principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:applications:read")),
    session: AsyncSession = Depends(get_db),
) -> list[Application]:
    stmt = select(Application).order_by(Application.client_id.asc())
    if status_filter:
        stmt = stmt.where(Application.status == status_filter)
    if auth_mode:
        stmt = stmt.where(Application.auth_mode == auth_mode)
    return list((await session.execute(stmt)).scalars())


@router.get("/{application_id}", response_model=ApplicationResponse)
async def get_application(
    application_id: uuid.UUID,
    _principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:applications:read")),
    session: AsyncSession = Depends(get_db),
) -> Application:
    app = (await session.execute(select(Application).where(Application.id == application_id))).scalar_one_or_none()
    if app is None:
        raise NotFoundError(f"Application {application_id} not found")
    return app


@router.post("", response_model=ApplicationResponse, status_code=status.HTTP_201_CREATED)
async def create_application(
    body: ApplicationCreate,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:applications:write")),
    session: AsyncSession = Depends(get_db),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> Application:
    existing = (
        await session.execute(select(Application).where(Application.client_id == body.client_id))
    ).scalar_one_or_none()
    if existing is not None:
        raise ConflictError(f"Application with client_id '{body.client_id}' already exists")

    caller_id = get_caller_uuid(principal)
    kc_client_uuid: str | None = None
    if body.provision_in_keycloak and body.auth_mode in {"shared_sso", "isolated_realm"}:
        target_realm = body.keycloak_realm or "lokoon"
        if body.auth_mode == "isolated_realm":
            await kc.ensure_realm(
                target_realm,
                display_name=f"{body.name} (Isolated Auth)",
            )
        existing_clients = await kc.list_clients(client_id=body.client_id, realm=target_realm)
        if existing_clients and existing_clients[0].get("id"):
            kc_client_uuid = str(existing_clients[0]["id"])
        else:
            kc_payload = _kc_client_payload(body)
            kc_client_uuid = await kc.create_client(kc_payload, realm=target_realm) or None

    app = Application(
        client_id=body.client_id,
        name=body.name,
        description=body.description,
        client_type=body.client_type,
        auth_mode=body.auth_mode,
        keycloak_realm=body.keycloak_realm,
        status="active",
        allowed_redirect_uris=body.allowed_redirect_uris,
        allowed_origins=body.allowed_origins,
        logout_redirect_uris=body.logout_redirect_uris,
        scopes=body.scopes,
        optional_scopes=body.optional_scopes,
        audiences=body.audiences,
        branding=body.branding,
        session_policy=body.session_policy,
        auth_policy=body.auth_policy,
        credential_expires_at=body.credential_expires_at,
        keycloak_client_uuid=kc_client_uuid,
        created_by=caller_id,
        updated_by=caller_id,
    )
    session.add(app)
    await session.flush()

    await enqueue_outbox_event(
        session,
        event_type=IamEventType.APPLICATION_CREATED,
        aggregate_type="application",
        aggregate_id=str(app.id),
        aggregate_version=app.version,
        payload=ApplicationLifecyclePayload(
            application_id=str(app.id),
            client_id=app.client_id,
            client_type=app.client_type,
            actor_id=str(caller_id),
        ),
    )
    await session.commit()
    await session.refresh(app)
    return app


@router.get("/{application_id}/oidc-config", response_model=ApplicationOidcConfigResponse)
async def get_application_oidc_config(
    application_id: uuid.UUID,
    _principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:applications:read")),
    session: AsyncSession = Depends(get_db),
) -> ApplicationOidcConfigResponse:
    app = (await session.execute(select(Application).where(Application.id == application_id))).scalar_one_or_none()
    if app is None:
        raise NotFoundError(f"Application {application_id} not found")

    if app.auth_mode == "external_independent" or not app.keycloak_realm:
        return ApplicationOidcConfigResponse(
            application_id=app.id,
            client_id=app.client_id,
            client_type=app.client_type,
            auth_mode=app.auth_mode,
            sso_enabled=False,
            keycloak_realm=None,
            issuer_url=None,
            discovery_url=None,
            jwks_url=None,
            authorization_endpoint=None,
            token_endpoint=None,
            audiences=app.audiences,
            notes="External independent mode: this application manages its own authentication outside Lokoon Keycloak.",
        )

    base_url = get_settings().kc_public_url.rstrip("/")
    realm = app.keycloak_realm
    issuer_url = f"{base_url}/realms/{realm}"
    oidc_base = f"{issuer_url}/protocol/openid-connect"
    sso_enabled = app.auth_mode == "shared_sso"
    notes = (
        "Shares centralized Lokoon SSO login & sessions across the 'lokoon' realm."
        if sso_enabled
        else f"Isolated auth realm '{realm}': separate user accounts, credentials, and SSO cookie boundary from 'lokoon'."
    )
    return ApplicationOidcConfigResponse(
        application_id=app.id,
        client_id=app.client_id,
        client_type=app.client_type,
        auth_mode=app.auth_mode,
        sso_enabled=sso_enabled,
        keycloak_realm=realm,
        issuer_url=issuer_url,
        discovery_url=f"{issuer_url}/.well-known/openid-configuration",
        jwks_url=f"{oidc_base}/certs",
        authorization_endpoint=f"{oidc_base}/auth",
        token_endpoint=f"{oidc_base}/token",
        audiences=app.audiences or [app.client_id],
        notes=notes,
    )


@router.patch("/{application_id}", response_model=ApplicationResponse)
async def update_application(
    application_id: uuid.UUID,
    body: ApplicationUpdate,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions()),
    session: AsyncSession = Depends(get_db),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> Application:
    app = (await session.execute(select(Application).where(Application.id == application_id))).scalar_one_or_none()
    if app is None:
        raise NotFoundError(f"Application {application_id} not found")
    updates = body.model_dump(exclude_unset=True, exclude={"version"})
    _authorize_application_update(principal, app, set(updates))
    if "auth_mode" in updates or "keycloak_realm" in updates:
        enforce_step_up_mfa(principal)  # switching login mode can lock every user out of the app
    assert_expected_version(app, body.version)

    caller_id = get_caller_uuid(principal)
    old_realm = app.keycloak_realm
    next_mode = updates.get("auth_mode", app.auth_mode)
    next_realm = updates.get("keycloak_realm", app.keycloak_realm)
    if next_mode == "shared_sso":
        next_realm = "lokoon"
    elif next_mode == "external_independent":
        next_realm = None
    elif next_mode == "isolated_realm" and (not next_realm or next_realm in {"lokoon", "master"}):
        raise ValidationError(
            "isolated_realm applications require a dedicated keycloak_realm other than 'lokoon' or 'master'"
        )
    if "auth_mode" in updates or "keycloak_realm" in updates:
        updates["auth_mode"] = next_mode
        updates["keycloak_realm"] = next_realm

    for field_name, value in updates.items():
        setattr(app, field_name, value)
    if body.status == "deleted" and app.deleted_at is None:
        app.deleted_at = datetime.now(UTC)
    app.updated_by = caller_id
    if _KC_SYNC_FIELDS & set(updates):
        # Before commit: if Keycloak rejects the change, the registry change is rolled back too.
        await _sync_keycloak_client(kc, app, old_realm)
    await session.flush()

    if body.status in {"suspended", "deleted"}:
        await enqueue_outbox_event(
            session,
            event_type=IamEventType.APPLICATION_REVOKED,
            aggregate_type="application",
            aggregate_id=str(app.id),
            aggregate_version=app.version,
            payload=ApplicationLifecyclePayload(
                application_id=str(app.id),
                client_id=app.client_id,
                client_type=app.client_type,
                actor_id=str(caller_id),
            ),
        )
    await session.commit()
    await session.refresh(app)
    return app


@router.get("/{application_id}/credentials", response_model=list[CredentialMetadataResponse])
async def list_application_credentials(
    application_id: uuid.UUID,
    _principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:applications:read")),
    session: AsyncSession = Depends(get_db),
) -> list[CredentialMetadata]:
    app = (await session.execute(select(Application).where(Application.id == application_id))).scalar_one_or_none()
    if app is None:
        raise NotFoundError(f"Application {application_id} not found")
    stmt = (
        select(CredentialMetadata)
        .where(CredentialMetadata.application_id == application_id)
        .order_by(CredentialMetadata.rotation_number.desc())
    )
    return list((await session.execute(stmt)).scalars())


@router.post("/{application_id}/rotate-secret", response_model=SecretRotationResponse)
async def rotate_application_secret(
    application_id: uuid.UUID,
    body: SecretRotationRequest = SecretRotationRequest(),
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:applications:rotate_secret")),
    session: AsyncSession = Depends(get_db),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> SecretRotationResponse:
    enforce_step_up_mfa(principal)

    app = (await session.execute(select(Application).where(Application.id == application_id))).scalar_one_or_none()
    if app is None:
        raise NotFoundError(f"Application {application_id} not found")
    if app.auth_mode == "external_independent":
        raise ValidationError("External independent applications manage credentials outside Keycloak/IAM")
    if app.client_type != "confidential":
        raise ValidationError("Public clients do not have client secrets to rotate")

    target_realm = app.keycloak_realm or "lokoon"
    new_secret: str | None = None
    if app.keycloak_client_uuid:
        rot = await kc.rotate_client_secret(app.keycloak_client_uuid, realm=target_realm)
        new_secret = rot.get("value")
    if not new_secret:
        clients = await kc.list_clients(client_id=app.client_id, realm=target_realm)
        if clients and clients[0].get("id"):
            app.keycloak_client_uuid = clients[0]["id"]
            rot = await kc.rotate_client_secret(app.keycloak_client_uuid, realm=target_realm)
            new_secret = rot.get("value")
    if not new_secret:
        new_secret = f"lok_sec_{secrets.token_urlsafe(32)}"

    now = datetime.now(UTC)
    expires_at = now + timedelta(days=body.expires_in_days)

    prev_active = (
        await session.execute(
            select(CredentialMetadata)
            .where(
                CredentialMetadata.application_id == app.id,
                CredentialMetadata.status == "active",
            )
            .order_by(CredentialMetadata.rotation_number.desc())
        )
    ).scalar_one_or_none()

    max_rot = (
        await session.execute(
            select(func.coalesce(func.max(CredentialMetadata.rotation_number), 0)).where(
                CredentialMetadata.application_id == app.id
            )
        )
    ).scalar_one()

    if prev_active is not None:
        prev_active.status = "revoked"
        prev_active.revoked_at = now

    prefix, fingerprint = hash_secret_fingerprint(new_secret)
    caller_id = get_caller_uuid(principal)
    cred = CredentialMetadata(
        subject_type="application",
        application_id=app.id,
        key_id=f"{app.client_id}-v{max_rot + 1}",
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
    app.credential_expires_at = expires_at
    app.updated_by = caller_id
    await session.flush()

    await enqueue_outbox_event(
        session,
        event_type=IamEventType.CREDENTIALS_CHANGED,
        aggregate_type="application",
        aggregate_id=str(app.id),
        aggregate_version=app.version,
        payload=CredentialsChangedPayload(
            user_id=app.client_id,
            credential_type="client_secret",
            action="rotated",
            actor_id=str(caller_id),
        ),
    )
    await session.commit()

    return SecretRotationResponse(
        credential_id=cred.id,
        client_id=app.client_id,
        secret_prefix=prefix,
        secret_fingerprint=fingerprint,
        rotation_number=cred.rotation_number,
        expires_at=expires_at,
        client_secret=new_secret,
    )
