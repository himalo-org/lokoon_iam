"""auth-service reconciliation and JWKS / realm signing key metadata endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from lokoon_auth import AuthenticatedPrincipal
from lokoon_events import IamEventType, RoleMembershipPayload
from sqlalchemy.ext.asyncio import AsyncSession

from app.clients.idp_admin import IdpAdminProtocol
from app.core.database import get_db
from app.core.deps import get_idp_admin
from app.core.observability import IDP_SYNC_TOTAL
from app.core.security import enforce_step_up_mfa, get_caller_uuid, require_iam_permissions
from app.schemas.iam import ReconcileRequest
from app.services import token_roles
from app.services.outbox_service import enqueue_outbox_event
from app.services.reconciliation import reconcile_with_idp

router = APIRouter(prefix="/api/v1", tags=["reconciliation"])


@router.post("/reconcile/idp")
async def reconcile_idp(
    body: ReconcileRequest = ReconcileRequest(),
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:reconcile:execute")),
    session: AsyncSession = Depends(get_db),
    idp: IdpAdminProtocol = Depends(get_idp_admin),
) -> dict[str, Any]:
    enforce_step_up_mfa(principal)
    try:
        summary = await reconcile_with_idp(session, idp, dry_run=body.dry_run)
        # Grants made before roles reached tokens (or missed by a failed sync): add what's missing.
        added = await token_roles.backfill(session, idp, dry_run=body.dry_run)
        summary["role_mappings_added"] = added
        if not body.dry_run:
            actor = str(get_caller_uuid(principal))
            for a in added:
                await enqueue_outbox_event(
                    session,
                    event_type=IamEventType.ROLE_ASSIGNED,
                    aggregate_type="role_mapping_backfill",
                    aggregate_id=a["user_id"],
                    aggregate_version=1,
                    payload=RoleMembershipPayload(
                        role_id=a["role_id"],
                        role_name=a["role"],
                        subject_id=a["user_id"],
                        scope="client" if a["client_id"] else "realm",
                        client_id=a["client_id"],
                        actor_id=actor,
                    ),
                )
        if not body.dry_run:
            await session.commit()
        IDP_SYNC_TOTAL.labels(operation="reconcile", status="success").inc()
        return summary
    except Exception:
        IDP_SYNC_TOTAL.labels(operation="reconcile", status="error").inc()
        raise


@router.get("/jwks/metadata")
async def get_jwks_metadata(
    _principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:applications:read")),
    idp: IdpAdminProtocol = Depends(get_idp_admin),
) -> dict[str, Any]:
    realm_keys = await idp.get_realm_keys()
    jwks = await idp.get_jwks()
    return {"realm_keys": realm_keys, "jwks": jwks}
