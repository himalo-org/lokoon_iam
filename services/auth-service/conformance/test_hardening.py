"""Hardening: rate limits, headers, introspection, events, claim mappers, client TTL."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets

import httpx

from conftest import APP, BASE, IAM_SECRET, OIDC, PASSWORD, PORTAL, admin_token, create_user, password_grant

ADMIN = f"{BASE}/admin/realms"
INTERACTIVE_LIMIT = int(os.environ.get("RATE_LIMIT_INTERACTIVE_PER_MINUTE", "30"))


def claims(jwt: str) -> dict:
    part = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


async def test_security_headers(client):
    r = await client.get("/health/live")
    assert r.headers["x-content-type-options"] == "nosniff"


async def test_sign_in_limit_is_per_account(client):
    """A server-side app's users share its IP: one account hammered must not block the others."""
    url = f"{BASE}/realms/lokoon/protocol/openid-connect/token"
    ip = {"X-Real-IP": "198.19.0.21"}
    form = {"grant_type": "password", "client_id": PORTAL, "password": "wrong"}
    hammered = f"nobody-{secrets.token_hex(4)}"
    statuses = [(await client.post(url, data={**form, "username": hammered}, headers=ip)).status_code
                for _ in range(INTERACTIVE_LIMIT + 1)]
    assert 429 not in statuses[:INTERACTIVE_LIMIT] and statuses[-1] == 429
    other = await client.post(url, data={**form, "username": f"other-{secrets.token_hex(4)}"}, headers=ip)
    assert other.status_code == 400 and other.json()["error"] == "invalid_grant"


async def test_interactive_rate_limit_per_ip(client):
    url = f"{BASE}/realms/lokoon/login-actions/forgot-password"
    # A new name each time: forgot-password also limits each username (3 a minute).
    statuses = [(await client.post(url, json={"username": f"x{i}"})).status_code
                for i in range(INTERACTIVE_LIMIT + 1)]
    assert 429 not in statuses[:INTERACTIVE_LIMIT]
    limited = await client.post(url, data={})
    assert limited.status_code == 429 and 0 < int(limited.headers["retry-after"]) <= 60
    # The body is never read, so the connection is closed; proxies must be told (else 500/502s).
    assert limited.headers["connection"] == "close"
    # Another IP is unaffected.
    async with httpx.AsyncClient(headers={"X-Real-IP": "198.19.0.7"}) as other:
        assert (await other.post(url, data={})).status_code != 429


async def test_introspection(client):
    tok = (await client.post(f"{OIDC}/token", data={"grant_type": "client_credentials"},
                             auth=("lokoon-iam-management-api", IAM_SECRET))).json()["access_token"]
    url = f"{OIDC}/token/introspect"
    me = ("lokoon-iam-management-api", IAM_SECRET)
    live = (await client.post(url, data={"token": tok}, auth=me)).json()
    assert live["active"] is True and live["client_id"] == "lokoon-iam-management-api" and live["exp"] > 0
    assert (await client.post(url, data={"token": "garbage"}, auth=me)).json() == {"active": False}
    assert (await client.post(url, data={"token": tok})).status_code == 401  # unauthenticated
    disc = (await client.get(f"{BASE}/realms/lokoon/.well-known/openid-configuration")).json()
    assert disc["introspection_endpoint"] == url


async def test_introspection_sees_logout(client):
    """Refresh token and session-bound access token go inactive as soon as the session ends."""
    h = await admin_token(client)
    _, username = await create_user(client, h)
    tokens = (await password_grant(client, username, client_id=APP, scope="openid offline_access")).json()
    me = ("lokoon-iam-management-api", IAM_SECRET)
    url = f"{OIDC}/token/introspect"
    assert (await client.post(url, data={"token": tokens["access_token"]}, auth=me)).json()["active"]
    # Refresh tokens are only visible to the client they were issued to.
    rt = (await client.post(url, data={"token": tokens["refresh_token"], "token_type_hint": "refresh_token"},
                            auth=me)).json()
    assert rt == {"active": False}
    sid = claims(tokens["access_token"])["sid"]
    assert (await client.delete(f"{ADMIN}/lokoon/sessions/{sid}", headers=h)).status_code == 204
    assert (await client.post(url, data={"token": tokens["access_token"]}, auth=me)).json() == {"active": False}


async def test_events_api_and_credential_events(client):
    h = await admin_token(client)
    user_id, username = await create_user(client, h)
    await password_grant(client, username, "wrong-password", client_id=APP)
    resp = await password_grant(client, username, PASSWORD, client_id=APP)
    assert resp.status_code == 200
    events = (await client.get(f"{ADMIN}/lokoon/events", headers=h, params={"user": user_id})).json()
    types = [e["event_type"] for e in events]
    assert "auth.login" in types and "auth.login_failed" in types
    # create_user set a password -> DB trigger -> platform event in the event-contract shape.
    cred = next(e for e in events if e["event_type"] == "iam.credentials.changed")
    assert cred["payload"] == {"user_id": user_id, "credential_type": "password", "action": "added"}
    assert cred["producer"] == "auth-service" and cred["schema_version"] == "1.0"
    only = (await client.get(f"{ADMIN}/lokoon/events", headers=h,
                             params={"user": user_id, "type": "auth.login"})).json()
    assert {e["event_type"] for e in only} == {"auth.login"}
    # Needs view-events.
    tok = (await client.post(f"{OIDC}/token", data={"grant_type": "client_credentials"},
                             auth=("lokoon-iam-management-api", IAM_SECRET))).json()["access_token"]
    r = await client.get(f"{ADMIN}/lokoon/events", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code in (200, 403)


async def test_events_are_delivered(client):
    """The dispatcher marks platform events delivered (RabbitMQ publish confirmed) within seconds."""
    h = await admin_token(client)
    user_id, _ = await create_user(client, h)
    for _ in range(20):
        await asyncio.sleep(0.5)
        r = await client.get(f"{ADMIN}/lokoon/events", headers=h,
                             params={"user": user_id, "type": "iam.credentials.changed"})
        if r.json() and r.json()[0].get("delivered"):
            break
    assert r.json()[0]["delivered"], r.json()


async def test_client_claim_mappers_and_ttl(client):
    h = await admin_token(client)
    cid = f"svc-{secrets.token_hex(3)}"
    created = await client.post(f"{ADMIN}/lokoon/clients", headers=h, json={
        "clientId": cid, "publicClient": False, "serviceAccountsEnabled": True, "standardFlowEnabled": False,
        "attributes": {"claim.plan": "static:pro", "claim.tenant": "attr:tenant", "claim.sub": "static:evil",
                       "access.token.lifespan": "900"}})
    assert created.status_code == 201
    uuid = created.headers["location"].rsplit("/", 1)[-1]
    sa = (await client.get(f"{ADMIN}/lokoon/clients/{uuid}/service-account-user", headers=h)).json()
    assert (await client.put(f"{ADMIN}/lokoon/users/{sa['id']}", headers=h,
                             json={"attributes": {"tenant": ["acme"]}})).status_code == 204
    secret = (await client.post(f"{ADMIN}/lokoon/clients/{uuid}/client-secret", headers=h)).json()["value"]
    tok = (await client.post(f"{OIDC}/token", data={"grant_type": "client_credentials"}, auth=(cid, secret))).json()
    c = claims(tok["access_token"])
    assert c["plan"] == "pro" and c["tenant"] == "acme"
    assert c["sub"] == sa["id"], "reserved claims can't be overridden by mappers"
    assert tok["expires_in"] == 900 and c["exp"] - c["iat"] == 900
    assert (await client.delete(f"{ADMIN}/lokoon/clients/{uuid}", headers=h)).status_code == 204


async def test_chosen_username_and_availability(client):
    from conftest import register, unique_email
    avail = f"{BASE}/realms/lokoon/username-available"
    name = f"ada.{secrets.token_hex(4)}"
    assert (await client.get(avail, params={"username": name})).json() == {"available": True}
    for bad in ["ab", "admin", "x@y.com", "-ada"]:
        body = (await client.get(avail, params={"username": bad})).json()
        assert body["available"] is False and body["reason"], bad
    done = await register(client, unique_email(), username=name.upper())
    assert done.status_code == 201, done.text[:300]
    # The registering replica knows at once (no poll wait); case-insensitive.
    assert (await client.get(avail, params={"username": name.title()})).json()["available"] is False
    r = await password_grant(client, name.upper(), PASSWORD, client_id=APP)
    assert r.status_code == 200, r.text
    dup = await register(client, unique_email(), username=name, verify=False)
    assert dup.status_code == 409 and "already in use" in dup.text
    assert (await client.get(f"{BASE}/realms/no-such-realm/username-available",
                             params={"username": "free-name-1"})).status_code == 404


async def test_user_deletion_is_announced(client):
    """Deleting a user publishes iam.user.deleted with the global id (user-service and push tokens
    are keyed on it); service accounts don't."""
    h = await admin_token(client)
    gid = f"gid-{secrets.token_hex(6)}"
    user_id, _ = await create_user(client, h, attributes={"global_user_id": [gid]})
    assert (await client.delete(f"{ADMIN}/lokoon/users/{user_id}", headers=h)).status_code == 204
    for _ in range(20):
        r = (await client.get(f"{ADMIN}/lokoon/events", headers=h,
                              params={"user": user_id, "type": "iam.user.deleted"})).json()
        if r and r[0].get("delivered"):
            break
        await asyncio.sleep(0.5)
    assert r[0]["payload"] == {"user_id": gid, "deletion_mode": "hard_delete", "requested_by": "auth-service"}
    assert r[0]["delivered"], r


async def test_user_lifecycle_is_announced(client):
    """Created, suspended (disabled), reactivated, verified: so user-service and the Places/Events
    sync queues track users created and changed in auth-service, not only deletions."""
    h = await admin_token(client)
    gid = f"gid-{secrets.token_hex(6)}"
    user_id, username = await create_user(client, h, attributes={"global_user_id": [gid]})
    u = f"{ADMIN}/lokoon/users/{user_id}"
    assert (await client.put(u, headers=h, json={"enabled": False})).status_code == 204
    assert (await client.put(u, headers=h, json={"enabled": True})).status_code == 204

    async def event(kind: str) -> dict:
        for _ in range(20):
            r = (await client.get(f"{ADMIN}/lokoon/events", headers=h, params={"user": user_id, "type": kind})).json()
            if r and r[0].get("delivered"):
                return r[0]["payload"]
            await asyncio.sleep(0.5)
        raise AssertionError(f"{kind} not delivered: {r}")

    created = await event("iam.user.created")
    assert created["user_id"] == gid and created["idp_id"] == user_id and created["username"] == username.lower()
    assert (await event("iam.user.suspended")) == {"user_id": gid, "reason_code": "disabled", "suspended_by": "auth-service"}
    assert (await event("iam.user.reactivated")) == {"user_id": gid, "reactivated_by": "auth-service"}


async def test_refresh_reuse_ends_the_session(client):
    """Reuse of a rotated refresh token is treated as theft: the session ends, so its access tokens die
    everywhere (introspection, and services via iam.session.revoked), not only its refresh tokens."""
    from conftest import refresh, signed_in

    tokens, _ = await signed_in(client)
    me = ("lokoon-iam-management-api", IAM_SECRET)
    url = f"{OIDC}/token/introspect"
    assert (await client.post(url, data={"token": tokens["access_token"]}, auth=me)).json()["active"]
    r1 = await refresh(client, tokens["refresh_token"])
    assert (await refresh(client, tokens["refresh_token"]))["error"] == "invalid_grant"  # reuse
    assert (await refresh(client, r1["refresh_token"]))["error"] == "invalid_grant"
    for at in (tokens["access_token"], r1["access_token"]):
        assert not (await client.post(url, data={"token": at}, auth=me)).json()["active"]
