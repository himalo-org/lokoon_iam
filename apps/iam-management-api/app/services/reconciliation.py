"""auth-service <-> PostgreSQL reconciliation service."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.clients.idp_admin import IdpAdminProtocol
from app.models.iam import Application, Role


async def reconcile_with_idp(
    session: AsyncSession,
    idp: IdpAdminProtocol,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Reconcile applications and platform/application roles between DB and auth-service."""
    summary: dict[str, Any] = {
        "dry_run": dry_run,
        "clients_matched": 0,
        "clients_created": [],
        "clients_updated": [],
        "realm_roles_created": [],
        "client_roles_created": [],
    }

    idp_clients = {c["clientId"]: c for c in await idp.list_clients() if c.get("clientId")}
    apps = list((await session.execute(select(Application).where(Application.status != "deleted"))).scalars())

    for app in apps:
        idp_client = idp_clients.get(app.client_id)
        if idp_client is None:
            summary["clients_created"].append(app.client_id)
            if not dry_run:
                created_uuid = await idp.create_client(
                    {
                        "clientId": app.client_id,
                        "name": app.name,
                        "enabled": app.status == "active",
                        "publicClient": app.client_type == "public",
                        "standardFlowEnabled": True,
                        "serviceAccountsEnabled": app.client_type != "public",
                        "webOrigins": app.allowed_origins,
                        "attributes": {"audiences": app.audiences},
                        "protocol": "openid-connect",
                    }
                )
                if created_uuid:
                    app.idp_client_uuid = created_uuid
                    idp_clients[app.client_id] = {"id": created_uuid, "clientId": app.client_id}
        else:
            summary["clients_matched"] += 1
            if not dry_run and app.idp_client_uuid != idp_client.get("id"):
                app.idp_client_uuid = idp_client.get("id")
                summary["clients_updated"].append(app.client_id)

    idp_realm_roles = {r["name"] for r in await idp.list_realm_roles() if r.get("name")}
    platform_roles = list(
        (await session.execute(select(Role).where(Role.scope_type == "platform"))).scalars()
    )
    for role in platform_roles:
        if role.name not in idp_realm_roles:
            summary["realm_roles_created"].append(role.name)
            if not dry_run:
                await idp.create_realm_role(role.name, role.description)

    app_by_id = {app.id: app for app in apps}
    app_roles = list(
        (await session.execute(select(Role).where(Role.scope_type == "application"))).scalars()
    )
    client_roles_cache: dict[str, set[str]] = {}
    for role in app_roles:
        app = app_by_id.get(role.app_id) if role.app_id else None
        if not app:
            continue
        idp_client = idp_clients.get(app.client_id)
        idp_uuid = (idp_client or {}).get("id") or app.idp_client_uuid
        if not idp_uuid:
            continue
        if idp_uuid not in client_roles_cache:
            client_roles_cache[idp_uuid] = {
                r["name"] for r in await idp.list_client_roles(idp_uuid) if r.get("name")
            }
        if role.name not in client_roles_cache[idp_uuid]:
            summary["client_roles_created"].append(f"{app.client_id}:{role.name}")
            if not dry_run:
                await idp.create_client_role(idp_uuid, role.name, role.description)
                client_roles_cache[idp_uuid].add(role.name)

    if not dry_run:
        await session.flush()
    return summary
