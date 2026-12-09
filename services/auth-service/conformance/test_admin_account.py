"""OIDC Admin REST (least privilege, realms, users, roles, clients) and Account REST."""

from __future__ import annotations

import secrets

import httpx
import jwt

from conftest import (
    APP, BASE, IAM_SECRET, OIDC, PASSWORD, PORTAL, PORTAL_CB, admin_token, create_user, exchange, login, pkce, query,
)
from test_app_sign_in import password_grant

ADMIN = f"{BASE}/admin/realms"


async def iam_sa_headers(c: httpx.AsyncClient) -> dict:
    return await admin_token(c, realm="lokoon", client_id="lokoon-iam-management-api", secret=IAM_SECRET)


async def test_iam_api_service_account_is_least_privilege(client):
    h = await iam_sa_headers(client)
    assert (await client.get(f"{ADMIN}/lokoon/users", headers=h, params={"max": 1})).status_code == 200
    assert (await client.get(f"{ADMIN}/lokoon/keys", headers=h)).status_code == 200
    # No cross-realm access, no realm creation, no granting admin-API powers.
    assert (await client.get(f"{ADMIN}/master", headers=h)).status_code == 401
    assert (await client.post(ADMIN, headers=h, json={"realm": f"x{secrets.token_hex(3)}"})).status_code == 401
    user_id, _ = await create_user(client, h)
    mgmt = (await client.get(f"{ADMIN}/lokoon/clients", headers=h, params={"clientId": "realm-management"})).json()[0]
    role = (await client.get(f"{ADMIN}/lokoon/clients/{mgmt['id']}/roles/realm-admin", headers=h)).json()
    grant = await client.post(f"{ADMIN}/lokoon/users/{user_id}/role-mappings/clients/{mgmt['id']}",
                              headers=h, json=[role])
    assert grant.status_code == 403
    assert (await client.get(f"{ADMIN}/lokoon/users")).status_code == 401


async def test_user_admin_lifecycle(client):
    h = await admin_token(client)
    user_id, username = await create_user(client, h, attributes={"global_user_id": "g-123"})
    dup = await client.post(f"{ADMIN}/lokoon/users", headers=h, json={"username": username})
    assert dup.status_code == 409
    weak = await client.post(f"{ADMIN}/lokoon/users", headers=h, json={
        "username": f"w-{secrets.token_hex(4)}", "credentials": [{"type": "password", "value": "short"}]})
    assert weak.status_code == 400

    found = (await client.get(f"{ADMIN}/lokoon/users", headers=h, params={"email": f"{username}@example.com"})).json()
    assert [u["id"] for u in found] == [user_id] and found[0]["attributes"]["global_user_id"] == ["g-123"]
    assert (await client.get(f"{ADMIN}/lokoon/users", headers=h, params={"email": f"x{username}@example.com"})).json() == []
    by_attr = (await client.get(f"{ADMIN}/lokoon/users", headers=h, params={"q": "global_user_id:g-123"})).json()
    assert user_id in [u["id"] for u in by_attr]
    assert (await client.get(f"{ADMIN}/lokoon/users/count", headers=h, params={"search": username})).json() == 1

    r = await client.put(f"{ADMIN}/lokoon/users/{user_id}", headers=h, json={"firstName": "Grace"})
    assert r.status_code == 204
    assert (await client.get(f"{ADMIN}/lokoon/users/{user_id}", headers=h)).json()["firstName"] == "Grace"

    # Sessions show up, can be listed and ended by an admin.
    verifier, challenge = pkce()
    resp = await login(client, username, PASSWORD, challenge=challenge)
    tokens = (await exchange(client, query(resp.headers["location"])["code"], verifier)).json()
    sessions = (await client.get(f"{ADMIN}/lokoon/users/{user_id}/sessions", headers=h)).json()
    assert len(sessions) == 1 and APP in sessions[0]["clients"].values()
    assert (await client.post(f"{ADMIN}/lokoon/users/{user_id}/logout", headers=h)).status_code == 204
    gone = await client.post(f"{OIDC}/token", data={"grant_type": "refresh_token", "client_id": APP,
                                                    "refresh_token": tokens["refresh_token"]})
    assert gone.json()["error"] == "invalid_grant"

    # Disable blocks login; federated identity links round-trip; delete removes.
    assert (await client.put(f"{ADMIN}/lokoon/users/{user_id}", headers=h, json={"enabled": False})).status_code == 204
    async with httpx.AsyncClient(base_url=BASE, timeout=30) as other:
        assert (await login(other, username, PASSWORD, challenge=pkce()[1])).status_code == 403
    link = await client.post(f"{ADMIN}/lokoon/users/{user_id}/federated-identity/google", headers=h,
                             json={"identityProvider": "google", "userId": f"g-{secrets.token_hex(4)}", "userName": "x"})
    assert link.status_code == 204
    assert (await client.get(f"{ADMIN}/lokoon/users/{user_id}/federated-identity", headers=h)).json()[0]["identityProvider"] == "google"
    assert (await client.delete(f"{ADMIN}/lokoon/users/{user_id}/federated-identity/google", headers=h)).status_code == 204
    assert (await client.delete(f"{ADMIN}/lokoon/users/{user_id}", headers=h)).status_code == 204
    assert (await client.get(f"{ADMIN}/lokoon/users/{user_id}", headers=h)).status_code == 404


async def test_roles_clients_and_secret_rotation(client):
    h = await admin_token(client)
    name = f"role-{secrets.token_hex(3)}"
    assert (await client.post(f"{ADMIN}/lokoon/roles", headers=h, json={"name": name})).status_code == 201
    assert (await client.post(f"{ADMIN}/lokoon/roles", headers=h, json={"name": name})).status_code == 409
    user_id, _ = await create_user(client, h, roles=(name,))
    mapped = (await client.get(f"{ADMIN}/lokoon/users/{user_id}/role-mappings/realm", headers=h)).json()
    assert name in [r["name"] for r in mapped]
    assert user_id in [u["id"] for u in (await client.get(f"{ADMIN}/lokoon/roles/{name}/users", headers=h)).json()]
    assert (await client.delete(f"{ADMIN}/lokoon/roles/user", headers=h)).status_code == 400  # built-in

    cid = f"svc-{secrets.token_hex(3)}"
    created = await client.post(f"{ADMIN}/lokoon/clients", headers=h, json={
        "clientId": cid, "publicClient": False, "serviceAccountsEnabled": True, "standardFlowEnabled": True,
        "redirectUris": ["https://app.example/cb"], "webOrigins": ["+"],
        "attributes": {"post.logout.redirect.uris": "https://app.example/*##+"}})
    assert created.status_code == 201
    uuid = created.headers["location"].rsplit("/", 1)[-1]
    rep = (await client.get(f"{ADMIN}/lokoon/clients/{uuid}", headers=h)).json()
    assert rep["webOrigins"] == ["https://app.example"]
    secret = (await client.post(f"{ADMIN}/lokoon/clients/{uuid}/client-secret", headers=h)).json()["value"]
    tok = await client.post(f"{OIDC}/token", data={"grant_type": "client_credentials"}, auth=(cid, secret))
    assert tok.status_code == 200
    sa = (await client.get(f"{ADMIN}/lokoon/clients/{uuid}/service-account-user", headers=h)).json()
    assert sa["username"] == f"service-account-{cid}"
    role = await client.post(f"{ADMIN}/lokoon/clients/{uuid}/roles", headers=h, json={"name": "reader"})
    assert role.status_code == 201
    reader = (await client.get(f"{ADMIN}/lokoon/clients/{uuid}/roles/reader", headers=h)).json()
    r = await client.post(f"{ADMIN}/lokoon/users/{user_id}/role-mappings/clients/{uuid}", headers=h, json=[reader])
    assert r.status_code == 204
    all_maps = (await client.get(f"{ADMIN}/lokoon/users/{user_id}/role-mappings", headers=h)).json()
    assert all_maps["clientMappings"][cid]["mappings"][0]["name"] == "reader"
    assert (await client.put(f"{ADMIN}/lokoon/clients/{uuid}", headers=h, json={"enabled": False})).status_code == 204
    assert (await client.post(f"{OIDC}/token", data={"grant_type": "client_credentials"},
                              auth=(cid, secret))).status_code == 401
    assert (await client.delete(f"{ADMIN}/lokoon/clients/{uuid}", headers=h)).status_code == 204

    keys = (await client.get(f"{ADMIN}/lokoon/keys", headers=h)).json()
    assert keys["keys"][0]["publicKey"] and keys["active"]["RS256"] == keys["keys"][0]["kid"]


async def test_isolated_realms(client):
    h = await admin_token(client)
    realm = f"tenant-{secrets.token_hex(3)}"
    assert (await client.post(ADMIN, headers=h, json={"realm": realm, "displayName": "Tenant"})).status_code == 201
    assert (await client.post(ADMIN, headers=h, json={"realm": realm})).status_code == 409
    assert (await client.get(f"{ADMIN}/{realm}", headers=h)).json()["realm"] == realm
    disc = (await client.get(f"{BASE}/realms/{realm}/.well-known/openid-configuration")).json()
    assert disc["issuer"] == f"{BASE}/realms/{realm}"

    created = await client.post(f"{ADMIN}/{realm}/clients", headers=h, json={
        "clientId": "tenant-api", "serviceAccountsEnabled": True, "secret": "tenant-secret-0123456789"})
    assert created.status_code == 201
    tenant = await admin_token(client, realm=realm, client_id="tenant-api", secret="tenant-secret-0123456789")
    claims = jwt.decode(tenant["Authorization"][7:], options={"verify_signature": False})
    assert claims["iss"] == f"{BASE}/realms/{realm}"
    # Users and tokens never cross realms.
    _, username = await create_user(client, h, realm=realm)
    async with httpx.AsyncClient(base_url=BASE, timeout=30) as other:
        assert (await login(other, username, PASSWORD, challenge=pkce()[1])).status_code == 401
    assert (await client.get(f"{ADMIN}/lokoon/users", headers=tenant)).status_code == 401
    assert (await client.delete(f"{ADMIN}/{realm}", headers=h)).status_code == 204
    assert (await client.get(f"{BASE}/realms/{realm}/.well-known/openid-configuration")).status_code == 404


async def test_account_rest_api(client):
    h = await admin_token(client)
    _, username = await create_user(client, h)
    # Only Lokoon's own apps may use the account API: sign in on the portal's form.
    tokens = (await password_grant(client, username)).json()
    bearer = {"Authorization": f"Bearer {tokens['access_token']}"}
    acct = f"{BASE}/realms/lokoon/account"

    me = (await client.get(acct, headers=bearer)).json()
    assert me["username"] == username
    sessions = (await client.get(f"{acct}/sessions", headers=bearer)).json()
    assert len(sessions) == 1 and sessions[0]["current"] is True
    assert sessions[0]["clients"][0]["clientId"] == PORTAL
    devices = (await client.get(f"{acct}/sessions/devices", headers=bearer)).json()
    assert devices[0]["sessions"][0]["id"] == sessions[0]["id"]
    creds = (await client.get(f"{acct}/credentials", headers=bearer)).json()
    assert {c["type"] for c in creds} >= {"password", "otp", "webauthn-passwordless"}
    apps = (await client.get(f"{acct}/applications", headers=bearer)).json()
    assert [a["clientId"] for a in apps] == [PORTAL] and apps[0]["inUse"]
    assert (await client.get(f"{acct}/linked-accounts", headers=bearer)).status_code == 200

    # A second device: ending "all other sessions" keeps the current one.
    async with httpx.AsyncClient(base_url=BASE, timeout=30) as phone:
        assert (await password_grant(phone, username)).status_code == 200
    assert len((await client.get(f"{acct}/sessions", headers=bearer)).json()) == 2
    assert (await client.delete(f"{acct}/sessions", headers=bearer, params={"current": "false"})).status_code == 204
    left = (await client.get(f"{acct}/sessions", headers=bearer)).json()
    assert len(left) == 1 and left[0]["current"]

    # Tokens of other clients can't drive the account API: a registered third-party app, a service account.
    verifier, challenge = pkce()
    resp = await login(client, username, PASSWORD, challenge=challenge)
    third = (await exchange(client, query(resp.headers["location"])["code"], verifier)).json()
    assert (await client.get(acct, headers={"Authorization": f"Bearer {third['access_token']}"})).status_code == 401
    sa = await admin_token(client, realm="lokoon", client_id="lokoon-iam-management-api", secret=IAM_SECRET)
    assert (await client.get(f"{acct}/sessions", headers=sa)).status_code == 401
    assert (await client.get(f"{acct}/sessions")).status_code == 401
    assert PORTAL_CB
