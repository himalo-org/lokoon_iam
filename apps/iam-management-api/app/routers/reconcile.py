"""Keycloak reconciliation and JWKS / realm signing key metadata endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from lokoon_auth import AuthenticatedPrincipal
from sqlalchemy.ext.asyncio import AsyncSession

from app.clients.keycloak_admin import KeycloakAdminProtocol
from app.core.database import get_db
from app.core.deps import get_keycloak_admin
from app.core.observability import KEYCLOAK_SYNC_TOTAL
from app.core.security import enforce_step_up_mfa, require_iam_permissions
from app.schemas.iam import ReconcileRequest
from app.services.reconciliation import reconcile_with_keycloak

router = APIRouter(prefix="/api/v1", tags=["reconciliation"])


@router.post("/reconcile/keycloak")
async def reconcile_keycloak(
    body: ReconcileRequest = ReconcileRequest(),
    principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:reconcile:execute")),
    session: AsyncSession = Depends(get_db),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> dict[str, Any]:
    enforce_step_up_mfa(principal)
    try:
        summary = await reconcile_with_keycloak(session, kc, dry_run=body.dry_run)
        if not body.dry_run:
            await session.commit()
        KEYCLOAK_SYNC_TOTAL.labels(operation="reconcile", status="success").inc()
        return summary
    except Exception:
        KEYCLOAK_SYNC_TOTAL.labels(operation="reconcile", status="error").inc()
        raise


@router.get("/jwks/metadata")
async def get_jwks_metadata(
    _principal: AuthenticatedPrincipal = Depends(require_iam_permissions("iam:applications:read")),
    kc: KeycloakAdminProtocol = Depends(get_keycloak_admin),
) -> dict[str, Any]:
    realm_keys = await kc.get_realm_keys()
    jwks = await kc.get_jwks()
    return {"realm_keys": realm_keys, "jwks": jwks}
