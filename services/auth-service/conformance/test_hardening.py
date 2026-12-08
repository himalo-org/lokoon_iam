"""Expert-review hardening: rate limits, headers, introspection, events, claim mappers, client TTL."""

from __future__ import annotations

import asyncio
import base64
import html
import json
import os
import secrets

import httpx
import pytest

from conftest import BASE, IAM_SECRET, OIDC, PASSWORD, admin_token, create_user, exchange, form_action, login, pkce, query, start_auth

ADMIN = f"{BASE}/admin/realms"
INTERACTIVE_LIMIT = int(os.environ.get("RATE_LIMIT_INTERACTIVE_PER_MINUTE", "30"))


def claims(jwt: str) -> dict:
    part = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


async def test_security_headers(client):
    r = await client.get("/health/live")
    assert r.headers["x-content-type-options"] == "nosniff"


async def test_interactive_rate_limit_per_ip(client):
    url = f"{BASE}/realms/lokoon/login-actions/authenticate"
    statuses = [(await client.post(url, data={"username": "x", "password": "y"})).status_code
                for _ in range(INTERACTIVE_LIMIT + 1)]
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
    verifier, challenge = pkce()
    resp = await login(client, username, PASSWORD, challenge=challenge, scope="openid offline_access")
    tokens = (await exchange(client, query(resp.headers["location"])["code"], verifier)).json()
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
    verifier, challenge = pkce()
    await login(client, username, "wrong-password", challenge=challenge)
    resp = await login(client, username, PASSWORD, challenge=challenge)
    assert resp.status_code == 303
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


@pytest.mark.parametrize("redirect", ["lokoon://auth/callback", "exp://192.168.1.20:8081/--/auth/callback"])
async def test_native_app_redirect_handoff(client, redirect):
    """App-scheme callbacks get a page that navigates by Refresh header + button (Custom Tabs/WebViews
    drop bare 30x redirects to external schemes), and the code in it still redeems."""
    h = await admin_token(client)
    _, user = await create_user(client, h)
    verifier, challenge = pkce()
    page = await client.get(f"{OIDC}/auth", params={
        "client_id": "lokoon-mobile", "redirect_uri": redirect, "response_type": "code",
        "scope": "openid", "code_challenge": challenge, "code_challenge_method": "S256", "state": "s1"})
    assert page.status_code == 200
    r = await client.post(form_action(page.text, "auth-form-login"), data={"username": user, "password": PASSWORD})
    assert r.status_code == 200 and "location" not in r.headers
    target = r.headers["refresh"].split("url=", 1)[1]
    assert target.startswith(redirect + "?") and f'href="{target}"' in html.unescape(r.text)
    params = httpx.URL(target).params
    assert params["state"] == "s1"
    t = await client.post(f"{OIDC}/token", data={
        "grant_type": "authorization_code", "code": params["code"], "redirect_uri": redirect,
        "client_id": "lokoon-mobile", "code_verifier": verifier})
    assert t.status_code == 200 and "id_token" in t.json()


async def test_script_scheme_redirect_refused(client):
    page = await client.get(f"{OIDC}/auth", params={
        "client_id": "lokoon-mobile", "redirect_uri": "javascript:alert(1)", "response_type": "code",
        "scope": "openid", "code_challenge": "x" * 43, "code_challenge_method": "S256"})
    assert page.status_code == 400


async def test_chosen_username_and_availability(client):
    from conftest import register, unique_email
    avail = f"{BASE}/realms/lokoon/username-available"
    name = f"ada.{secrets.token_hex(4)}"
    assert (await client.get(avail, params={"username": name})).json() == {"available": True}
    for bad in ["ab", "admin", "x@y.com", "-ada"]:
        body = (await client.get(avail, params={"username": bad})).json()
        assert body["available"] is False and body["reason"], bad
    done = await register(client, unique_email(), username=name.upper())
    assert done.status_code in (302, 303), done.text[:300]
    # The registering replica knows at once (no poll wait); case-insensitive.
    assert (await client.get(avail, params={"username": name.title()})).json()["available"] is False
    client.cookies.clear()
    verifier, challenge = pkce()
    r = await login(client, name.upper(), PASSWORD, challenge=challenge)
    assert r.status_code in (302, 303) and "code=" in r.headers["location"]
    client.cookies.clear()
    dup = await register(client, unique_email(), username=name, verify=False)
    assert dup.status_code == 400 and "already in use" in dup.text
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


async def test_pkce_downgrade_rejected_and_required_per_client(client):
    """RFC 9700 §2.1.1: a code issued without a challenge can't be redeemed with a code_verifier.
    Confidential clients opt into mandatory PKCE with `pkce.code.challenge.method = S256`."""
    h = await admin_token(client)
    _, user = await create_user(client, h)
    cid, cb = f"web-{secrets.token_hex(3)}", "https://app.example/cb"
    created = await client.post(f"{ADMIN}/lokoon/clients", headers=h, json={
        "clientId": cid, "publicClient": False, "standardFlowEnabled": True, "redirectUris": [cb]})
    assert created.status_code == 201
    uuid = created.headers["location"].rsplit("/", 1)[-1]
    secret = (await client.post(f"{ADMIN}/lokoon/clients/{uuid}/client-secret", headers=h)).json()["value"]
    try:
        rep = (await client.get(f"{ADMIN}/lokoon/clients/{uuid}", headers=h)).json()
        assert "pkce.code.challenge.method" not in rep["attributes"], "admin API must not claim PKCE is enforced"

        page = await start_auth(client, client_id=cid, redirect=cb)  # no PKCE: allowed for confidential
        r = await client.post(form_action(page.text, "auth-form-login"), data={"username": user, "password": PASSWORD})
        code = query(r.headers["location"])["code"]
        t = await client.post(f"{OIDC}/token", auth=(cid, secret), data={
            "grant_type": "authorization_code", "code": code, "redirect_uri": cb, "code_verifier": "v" * 43})
        assert t.status_code == 400 and t.json()["error"] == "invalid_grant"

        assert (await client.put(f"{ADMIN}/lokoon/clients/{uuid}", headers=h, json={
            "attributes": {"pkce.code.challenge.method": "S256"}})).status_code == 204
        no_pkce = await start_auth(client, client_id=cid, redirect=cb)
        assert query(no_pkce.headers["location"])["error"] == "invalid_request"
    finally:
        await client.delete(f"{ADMIN}/lokoon/clients/{uuid}", headers=h)
