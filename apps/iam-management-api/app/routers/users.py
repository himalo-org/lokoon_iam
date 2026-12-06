"""Keycloak user administration, session revocation, MFA, IdP links, and disabled impersonation."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, Request, status
from lokoon_auth import AuthenticatedPrincipal
from lokoon_events import (
    CredentialsChangedPayload,
    IamEventType,
    SecurityAlertPayload,
    SessionRevokedPayload,
    UserCreatedPayload,
    UserDeletedPayload,
    UserReactivatedPayload,
    UserSuspendedPayload,
    UserUpdatedPayload,
)
from sqlalchemy.ext.asyncio import AsyncSession

from app.clients.keycloak_admin import KeycloakAdminProtocol
from app.core.config import get_settings
from app.core.database import get_db
from app.core.deps import get_keycloak_admin
from app.core.exceptions import ImpersonationDisabledError
from app.core.security import (
    enforce_step_up_mfa,
    get_caller_uuid,
    require_iam_permissions,
)
from app.schemas.iam import (
    BulkUserActionRequest,
    KeycloakUserCreate,
    KeycloakUserUpdate,
    MfaActionRequest,
    UserSuspendRequest,
)
from app.services.outbox_service import enqueue_outbox_event

router = APIRouter(prefix="/api/v1/users", tags=["users"])


@router.get("")
async def search_users(
    search: str | None = None,
    email: str | None = None,
    username: str | None = None,
    first: int = 0,
    max_results: int = 50,
    _principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:users:read")),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> list[dict[str, Any]]:
    return await kc.search_users(
        search=search, email=email, username=username, first=first, max_results=max_results
    )


@router.get("/{user_id}")
async def get_user(
    user_id: str,
    _principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:users:read")),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> dict[str, Any]:
    return await kc.get_user(user_id)


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_user(
    body: KeycloakUserCreate,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:users:write")),
    session: AsyncSession = Depends(get_db),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> dict[str, Any]:
    global_id = body.global_user_id or uuid.uuid4()
    kc_payload: dict[str, Any] = {
        "username": body.username,
        "email": body.email,
        "enabled": body.enabled,
        "emailVerified": body.email_verified,
        "attributes": {"global_user_id": [str(global_id)]},
    }
    if body.first_name:
        kc_payload["firstName"] = body.first_name
    if body.last_name:
        kc_payload["lastName"] = body.last_name

    kc_user_id = await kc.create_user(kc_payload)
    await enqueue_outbox_event(
        session,
        event_type=IamEventType.USER_CREATED,
        aggregate_type="user",
        aggregate_id=str(global_id),
        aggregate_version=1,
        payload=UserCreatedPayload(
            user_id=str(global_id),
            keycloak_id=kc_user_id or None,
            username=body.username,
            email_verified=body.email_verified,
            status="active" if body.enabled else "disabled",
            roles=["user"],
        ),
    )
    await session.commit()
    return {"keycloak_user_id": kc_user_id, "global_user_id": str(global_id), "username": body.username}


@router.patch("/{user_id}")
async def update_user(
    user_id: str,
    body: KeycloakUserUpdate,
    _principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:users:write")),
    session: AsyncSession = Depends(get_db),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> dict[str, str]:
    payload: dict[str, Any] = {}
    changed: list[str] = []
    if body.email is not None:
        payload["email"] = body.email
        changed.append("email")
    if body.first_name is not None:
        payload["firstName"] = body.first_name
        changed.append("first_name")
    if body.last_name is not None:
        payload["lastName"] = body.last_name
        changed.append("last_name")
    if body.email_verified is not None:
        payload["emailVerified"] = body.email_verified
        changed.append("email_verified")
    if payload:
        await kc.update_user(user_id, payload)
        await enqueue_outbox_event(
            session,
            event_type=IamEventType.USER_UPDATED,
            aggregate_type="user",
            aggregate_id=user_id,
            aggregate_version=1,
            payload=UserUpdatedPayload(user_id=user_id, changed_fields=changed),
        )
        await session.commit()
    return {"user_id": user_id, "status": "updated"}


@router.post("/{user_id}/suspend")
async def suspend_user(
    user_id: str,
    body: UserSuspendRequest = UserSuspendRequest(),
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:users:suspend")),
    session: AsyncSession = Depends(get_db),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> dict[str, str]:
    enforce_step_up_mfa(principal)
    await kc.set_user_enabled(user_id, False)
    caller_id = str(get_caller_uuid(principal))
    await enqueue_outbox_event(
        session,
        event_type=IamEventType.USER_SUSPENDED,
        aggregate_type="user",
        aggregate_id=user_id,
        aggregate_version=1,
        payload=UserSuspendedPayload(
            user_id=user_id,
            reason_code=body.reason_code,
            suspended_by=caller_id,
        ),
    )
    await session.commit()
    return {"user_id": user_id, "status": "suspended"}


@router.post("/{user_id}/reactivate")
async def reactivate_user(
    user_id: str,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:users:suspend")),
    session: AsyncSession = Depends(get_db),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> dict[str, str]:
    enforce_step_up_mfa(principal)
    await kc.set_user_enabled(user_id, True)
    caller_id = str(get_caller_uuid(principal))
    await enqueue_outbox_event(
        session,
        event_type=IamEventType.USER_REACTIVATED,
        aggregate_type="user",
        aggregate_id=user_id,
        aggregate_version=1,
        payload=UserReactivatedPayload(user_id=user_id, reactivated_by=caller_id),
    )
    await session.commit()
    return {"user_id": user_id, "status": "active"}


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_user(
    user_id: str,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:users:delete")),
    session: AsyncSession = Depends(get_db),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> None:
    enforce_step_up_mfa(principal)
    await kc.delete_user(user_id)
    await enqueue_outbox_event(
        session,
        event_type=IamEventType.USER_DELETED,
        aggregate_type="user",
        aggregate_id=user_id,
        aggregate_version=1,
        payload=UserDeletedPayload(
            user_id=user_id,
            deletion_mode="hard_delete",
            requested_by=str(get_caller_uuid(principal)),
        ),
    )
    await session.commit()


@router.post("/bulk")
async def bulk_user_action(
    body: BulkUserActionRequest,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:users:suspend")),
    session: AsyncSession = Depends(get_db),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> dict[str, Any]:
    enforce_step_up_mfa(principal)
    caller_id = str(get_caller_uuid(principal))
    processed: list[str] = []
    for uid in body.user_ids:
        if body.action == "activate":
            await kc.set_user_enabled(uid, True)
            await enqueue_outbox_event(
                session,
                event_type=IamEventType.USER_REACTIVATED,
                aggregate_type="user",
                aggregate_id=uid,
                aggregate_version=1,
                payload=UserReactivatedPayload(user_id=uid, reactivated_by=caller_id),
            )
        elif body.action == "suspend":
            await kc.set_user_enabled(uid, False)
            await enqueue_outbox_event(
                session,
                event_type=IamEventType.USER_SUSPENDED,
                aggregate_type="user",
                aggregate_id=uid,
                aggregate_version=1,
                payload=UserSuspendedPayload(
                    user_id=uid, reason_code=body.reason_code, suspended_by=caller_id
                ),
            )
        elif body.action == "revoke_sessions":
            await kc.revoke_user_sessions(uid)
            await enqueue_outbox_event(
                session,
                event_type=IamEventType.SESSION_REVOKED,
                aggregate_type="user",
                aggregate_id=uid,
                aggregate_version=1,
                payload=SessionRevokedPayload(
                    user_id=uid, revoke_all=True, reason=body.reason_code, revoked_by=caller_id
                ),
            )
        processed.append(uid)
    await session.commit()
    return {"action": body.action, "count": len(processed), "user_ids": processed}


@router.get("/{user_id}/sessions")
async def list_user_sessions(
    user_id: str,
    _principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:sessions:read")),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> list[dict[str, Any]]:
    return await kc.list_user_sessions(user_id)


@router.post("/{user_id}/sessions/revoke")
async def revoke_all_user_sessions(
    user_id: str,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:sessions:revoke")),
    session: AsyncSession = Depends(get_db),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> dict[str, Any]:
    enforce_step_up_mfa(principal)
    await kc.revoke_user_sessions(user_id)
    rev_filter = getattr(request.app.state, "revocation_filter", None)
    if rev_filter is not None:
        rev_filter.revoke(f"user:{user_id}")
    await enqueue_outbox_event(
        session,
        event_type=IamEventType.SESSION_REVOKED,
        aggregate_type="user",
        aggregate_id=user_id,
        aggregate_version=1,
        payload=SessionRevokedPayload(
            user_id=user_id,
            revoke_all=True,
            reason="admin_revoked",
            revoked_by=str(get_caller_uuid(principal)),
        ),
    )
    await session.commit()
    return {"user_id": user_id, "revoked_all": True}


@router.delete("/{user_id}/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_single_session(
    user_id: str,
    session_id: str,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:sessions:revoke")),
    session: AsyncSession = Depends(get_db),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> None:
    enforce_step_up_mfa(principal)
    await kc.revoke_session(session_id)
    rev_filter = getattr(request.app.state, "revocation_filter", None)
    if rev_filter is not None:
        rev_filter.revoke(session_id)
    await enqueue_outbox_event(
        session,
        event_type=IamEventType.SESSION_REVOKED,
        aggregate_type="user",
        aggregate_id=user_id,
        aggregate_version=1,
        payload=SessionRevokedPayload(
            user_id=user_id,
            session_id=session_id,
            revoke_all=False,
            reason="admin_revoked_session",
            revoked_by=str(get_caller_uuid(principal)),
        ),
    )
    await session.commit()


@router.get("/{user_id}/mfa-credentials")
async def list_mfa_credentials(
    user_id: str,
    _principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:users:read")),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> list[dict[str, Any]]:
    return await kc.list_user_credentials(user_id)


@router.delete("/{user_id}/mfa-credentials/{credential_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_mfa_credential(
    user_id: str,
    credential_id: str,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:users:write")),
    session: AsyncSession = Depends(get_db),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> None:
    enforce_step_up_mfa(principal)
    await kc.delete_user_credential(user_id, credential_id)
    await enqueue_outbox_event(
        session,
        event_type=IamEventType.CREDENTIALS_CHANGED,
        aggregate_type="user",
        aggregate_id=user_id,
        aggregate_version=1,
        payload=CredentialsChangedPayload(
            user_id=user_id,
            credential_type="mfa",
            action="removed",
            actor_id=str(get_caller_uuid(principal)),
        ),
    )
    await session.commit()


@router.post("/{user_id}/required-actions")
async def trigger_required_actions(
    user_id: str,
    body: MfaActionRequest,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:users:write")),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> dict[str, Any]:
    enforce_step_up_mfa(principal)
    await kc.execute_actions_email(user_id, list(body.actions))
    return {"user_id": user_id, "actions": body.actions, "status": "dispatched"}


@router.get("/{user_id}/federated-identities")
async def list_linked_idps(
    user_id: str,
    _principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:users:read")),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> list[dict[str, Any]]:
    return await kc.list_federated_identities(user_id)


@router.delete("/{user_id}/federated-identities/{provider}", status_code=status.HTTP_204_NO_CONTENT)
async def unlink_idp(
    user_id: str,
    provider: str,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:users:write")),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> None:
    enforce_step_up_mfa(principal)
    await kc.unlink_federated_identity(user_id, provider)


@router.post("/{user_id}/impersonate")
async def impersonate_user(
    user_id: str,
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:users:write")),
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    settings = get_settings()
    if not settings.impersonation_enabled:
        await enqueue_outbox_event(
            session,
            event_type=IamEventType.SECURITY_ALERT,
            aggregate_type="user",
            aggregate_id=user_id,
            aggregate_version=1,
            payload=SecurityAlertPayload(
                alert_id=str(uuid.uuid4()),
                severity="high",
                category="impersonation_blocked",
                subject_id=user_id,
                details={"actor_id": str(get_caller_uuid(principal))},
            ),
        )
        await session.commit()
        raise ImpersonationDisabledError("User impersonation is disabled by platform security policy")
    raise ImpersonationDisabledError("User impersonation requires explicit break-glass approval")
