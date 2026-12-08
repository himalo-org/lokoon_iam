"""Tests for IdpAdminClient (httpx MockTransport), reconciliation, and live auth-service integration."""

from __future__ import annotations

import httpx
import pytest
from app.clients.idp_admin import IdpAdminClient, IdpSyncError
from app.core.config import get_settings
from app.models.iam import Application
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession


async def test_admin_client_never_escalates_to_platform_admin() -> None:
    calls: list[tuple[str, str]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url.path)))
        if request.url.path.endswith("/realms/lokoon/protocol/openid-connect/token"):
            return httpx.Response(200, json={"access_token": "sa-token", "expires_in": 60})
        if request.url.path.endswith("/realms/master/protocol/openid-connect/token"):
            form = dict(httpx.QueryParams(request.content.decode()))
            assert form == {"grant_type": "client_credentials", "client_id": "lokoon-platform-admin",
                            "client_secret": "platform-secret"}
            return httpx.Response(200, json={"access_token": "admin-token", "expires_in": 60})

        auth = request.headers.get("authorization", "")
        if auth == "Bearer sa-token" and "/admin/realms/lokoon/roles" in request.url.path:
            # Service account forbidden here: must surface as an error, never retry as master admin
            return httpx.Response(403, json={"error": "forbidden"})
        if auth == "Bearer admin-token" and request.url.path.endswith("/admin/realms/isolated-app"):
            return httpx.Response(200, json={"realm": "isolated-app"})

        if request.url.path.endswith("/admin/realms/lokoon/users") and request.method == "GET":
            return httpx.Response(200, json=[{"id": "auth-u1", "username": "alice", "enabled": True}])
        if request.url.path.endswith("/admin/realms/lokoon/clients/c1/client-secret"):
            return httpx.Response(200, json={"type": "secret", "value": "rotated-secret-val"})
        if request.url.path.endswith("/admin/realms/lokoon/keys"):
            return httpx.Response(200, json={"active": {"RS256": "kid-1"}, "keys": []})
        if request.url.path.endswith("/realms/lokoon/protocol/openid-connect/certs"):
            return httpx.Response(200, json={"keys": [{"kid": "kid-1", "kty": "RSA"}]})
        return httpx.Response(200, json={})

    http_client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
    idp = IdpAdminClient(
        base_url="http://idp.test",
        realm="lokoon",
        client_id="lokoon-iam-management-api",
        client_secret="sec",
        platform_admin_secret="platform-secret",
        async_client=http_client,
    )

    users = await idp.search_users(search="alice")
    assert len(users) == 1
    assert users[0]["username"] == "alice"

    rot = await idp.rotate_client_secret("c1")
    assert rot["value"] == "rotated-secret-val"

    keys = await idp.get_realm_keys()
    assert keys["active"]["RS256"] == "kid-1"
    jwks = await idp.get_jwks()
    assert jwks["keys"][0]["kid"] == "kid-1"
    assert ("POST", "/realms/master/protocol/openid-connect/token") not in calls

    with pytest.raises(IdpSyncError, match="403"):
        await idp._request("GET", "/admin/realms/lokoon/roles")
    assert ("POST", "/realms/master/protocol/openid-connect/token") not in calls

    # Explicit cross-realm call uses the platform-admin client once, without caching it for later calls.
    assert (await idp.get_realm("isolated-app")) == {"realm": "isolated-app"}
    assert ("POST", "/realms/master/protocol/openid-connect/token") in calls
    assert idp._token is not None and idp._token.access_token == "sa-token"


async def test_reconcile_and_user_lifecycle_endpoints(
    api_client: AsyncClient, db_session: AsyncSession, token_factory
) -> None:
    tok = token_factory(roles=["super_admin"], amr=["webauthn"])
    headers = {"Authorization": f"Bearer {tok}"}

    rec = await api_client.post("/api/v1/reconcile/idp", json={"dry_run": False}, headers=headers)
    assert rec.status_code == 200
    body = rec.json()
    assert body["clients_matched"] >= 9

    apps = list((await db_session.execute(select(Application))).scalars())
    assert all(a.idp_client_uuid is not None for a in apps)

    # Create, suspend, reactivate, revoke sessions, and delete user via auth-service mock
    u = (
        await api_client.post(
            "/api/v1/users",
            json={"username": "jdoe", "email": "jdoe@lokoon.local", "email_verified": True},
            headers=headers,
        )
    ).json()
    idp_uid = u["idp_user_id"]

    assert (
        await api_client.post(
            f"/api/v1/users/{idp_uid}/suspend",
            json={"reason_code": "policy_check"},
            headers=headers,
        )
    ).status_code == 200
    assert (
        await api_client.post(f"/api/v1/users/{idp_uid}/reactivate", headers=headers)
    ).status_code == 200
    assert (
        await api_client.post(f"/api/v1/users/{idp_uid}/sessions/revoke", headers=headers)
    ).status_code == 200
    assert (
        await api_client.delete(f"/api/v1/users/{idp_uid}", headers=headers)
    ).status_code == 204

    jwks_meta = await api_client.get("/api/v1/jwks/metadata", headers=headers)
    assert jwks_meta.status_code == 200
    assert "jwks" in jwks_meta.json()


async def test_live_idp_admin_integration() -> None:
    """Hits the live auth-service on :8005 if reachable to verify real realm/client/JWKS compatibility."""
    settings = get_settings()
    try:
        async with httpx.AsyncClient(timeout=3.0) as probe:
            r = await probe.get(f"{settings.idp_public_url}/realms/{settings.idp_realm}/.well-known/openid-configuration")
            if r.status_code != 200:
                return
    except Exception:
        return

    idp = IdpAdminClient(
        base_url=settings.idp_public_url,
        realm=settings.idp_realm,
        client_id=settings.idp_client_id,
        client_secret=settings.idp_client_secret,
        platform_admin_secret=settings.platform_admin_secret,
    )
    clients = await idp.list_clients(client_id="lokoon-iam-management-api")
    assert len(clients) == 1
    assert clients[0]["clientId"] == "lokoon-iam-management-api"
    jwks = await idp.get_jwks()
    assert len(jwks.get("keys", [])) >= 1
    keys = await idp.get_realm_keys()
    assert "keys" in keys
