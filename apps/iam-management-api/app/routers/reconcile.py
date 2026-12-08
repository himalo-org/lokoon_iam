"""auth-service reconciliation and JWKS / realm signing key metadata endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from lokoon_auth import AuthenticatedPrincipal
from sqlalchemy.ext.asyncio import AsyncSession

from app.clients.idp_admin import IdpAdminProtocol
from app.core.database import get_db
from app.core.deps import get_idp_admin
from app.core.observability import IDP_SYNC_TOTAL
from app.core.security import enforce_step_up_mfa, require_iam_permissions
from app.schemas.iam import ReconcileRequest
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
