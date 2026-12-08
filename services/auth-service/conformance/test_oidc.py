from __future__ import annotations

import jwt
import pytest
from lokoon_auth.jwks import JWKSCache
from lokoon_auth.models import AuthConfig
from lokoon_auth.validator import JWTValidator

from conftest import (
    IAM_SECRET, ISSUER, MAX_FAILURES, OIDC, PASSWORD, PORTAL, PORTAL_CB, exchange, form_action,
    login, pkce, query, refresh, register, signed_in, start_auth, unique_email,
)


def claims_of(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


async def test_discovery_and_jwks(client):
    d = (await client.get(f"{ISSUER}/.well-known/openid-configuration")).json()
    assert d["issuer"] == ISSUER and d["token_endpoint"] == f"{OIDC}/token"
    keys = (await client.get(d["jwks_uri"])).json()["keys"]
    assert keys[0]["alg"] == "RS256" and "d" not in keys[0]  # never publish the private part
    assert (await client.get("/realms/other/.well-known/openid-configuration")).status_code == 404


async def test_register_login_tokens_validate_with_sdk(client):
    email = unique_email()
    verifier, challenge = pkce()
    resp = await register(client, email=email, challenge=challenge)
    assert resp.status_code == 303 and resp.headers["location"].startswith(PORTAL_CB)
    q = query(resp.headers["location"])
    assert q["state"] == "st-1" and q["iss"] == ISSUER

    tokens = (await exchange(client, q["code"], verifier)).json()
    validator = JWTValidator(
        AuthConfig(issuer=ISSUER, jwks_url=f"{OIDC}/certs", audiences=["lokoon-user-service"]),
        jwks_cache=JWKSCache(f"{OIDC}/certs", async_client=client),
    )
    principal = await validator.validate_token(tokens["access_token"])
    assert principal.email == email and "user" in principal.realm_roles
    claims = claims_of(tokens["access_token"])
    assert claims["azp"] == PORTAL and claims["acr"] == "1" and claims["amr"] == ["pwd"]
    assert set(claims["aud"]) == {"lokoon-user-service", "lokoon-iam-management-api"}
    assert {"openid", "users:read", "profile"} <= set(claims["scope"].split())
    assert "lokoon-roles" not in claims["scope"]
    id_token = claims_of(tokens["id_token"])
    assert id_token["nonce"] == "n-1" and id_token["aud"] == PORTAL

    info = await client.get(f"{OIDC}/userinfo",
                            headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert info.status_code == 200 and info.json()["email"] == email
    assert (await client.get(f"{OIDC}/userinfo", headers={
        "Authorization": f"Bearer {tokens['id_token']}"})).status_code == 401


async def test_password_login_and_sso_reuse(client):
    _, email = await signed_in(client)
    client.cookies.clear()
    resp = await login(client, email.upper(), PASSWORD, challenge=pkce()[1])
    assert resp.status_code == 303
    # Second app: the SSO cookie skips the login form.
    again = await start_auth(client, challenge=pkce()[1])
    assert again.status_code == 302 and "code=" in again.headers["location"]
    forced = await start_auth(client, challenge=pkce()[1], prompt="login")
    assert forced.status_code == 200 and "Sign in" in forced.text


async def test_prompt_none_without_session(client):
    resp = await start_auth(client, challenge=pkce()[1], prompt="none")
    assert query(resp.headers["location"])["error"] == "login_required"


@pytest.mark.parametrize("redirect", [
    "https://evil.example/cb", "http://localhost:3101/auth/callback/../../x",
    "http://localhost:3101/auth/callback#frag", "http://localhost:3101/auth/callbackX",
])
async def test_unregistered_redirect_uri_is_never_followed(client, redirect):
    resp = await start_auth(client, redirect=redirect, challenge=pkce()[1])
    assert resp.status_code == 400 and "Invalid parameter: redirect_uri" in resp.text


async def test_pkce_required_and_enforced(client):
    no_pkce = await start_auth(client)
    assert query(no_pkce.headers["location"])["error"] == "invalid_request"
    plain = await start_auth(client, code_challenge="abc", code_challenge_method="plain")
    assert query(plain.headers["location"])["error"] == "invalid_request"

    verifier, challenge = pkce()
    resp = await register(client, unique_email(), challenge=challenge)
    code = query(resp.headers["location"])["code"]
    bad = await exchange(client, code, "wrong-verifier-" + "x" * 40)
    assert bad.json()["error"] == "invalid_grant"
    # The code was burned by the failed attempt.
    assert (await exchange(client, code, verifier)).json()["error"] == "invalid_grant"


async def test_code_replay_revokes_issued_tokens(client):
    verifier, challenge = pkce()
    resp = await register(client, unique_email(), challenge=challenge)
    code = query(resp.headers["location"])["code"]
    first = (await exchange(client, code, verifier)).json()
    assert (await exchange(client, code, verifier)).json()["error"] == "invalid_grant"
    assert (await refresh(client, first["refresh_token"]))["error"] == "invalid_grant"


async def test_redirect_uri_must_match_at_token_endpoint(client):
    verifier, challenge = pkce()
    resp = await register(client, unique_email(), challenge=challenge)
    code = query(resp.headers["location"])["code"]
    bad = await exchange(client, code, verifier, redirect="http://localhost:3101/other")
    assert bad.json()["error"] == "invalid_grant"


async def test_refresh_rotation_and_reuse_detection(client):
    tokens, _ = await signed_in(client)
    r1 = await refresh(client, tokens["refresh_token"])
    assert r1["refresh_token"] != tokens["refresh_token"] and r1["refresh_expires_in"] > 0
    # Replaying the old token revokes the whole family, including the new one.
    assert (await refresh(client, tokens["refresh_token"]))["error"] == "invalid_grant"
    assert (await refresh(client, r1["refresh_token"]))["error"] == "invalid_grant"


async def test_refresh_token_bound_to_client(client):
    tokens, _ = await signed_in(client)
    other = await refresh(client, tokens["refresh_token"], client_id="lokoon-places-web")
    assert other["error"] == "invalid_grant"


async def test_lockout_after_failures(client):
    _, email = await signed_in(client)
    client.cookies.clear()
    for _ in range(MAX_FAILURES):
        bad = await login(client, email, "Wrong-password-1!", challenge=pkce()[1])
        assert bad.status_code == 401 and "Invalid username or password." in bad.text
    locked = await login(client, email, PASSWORD, challenge=pkce()[1])
    assert locked.status_code == 401  # same message: lockout isn't disclosed
    unknown = await login(client, unique_email(), PASSWORD, challenge=pkce()[1])
    assert unknown.status_code == 401 and "Invalid username or password." in unknown.text


async def test_login_bound_to_browser_cookie(client):
    page = await start_auth(client, challenge=pkce()[1])
    action = form_action(page.text, "auth-form-login")
    client.cookies.clear()  # e.g. a login-CSRF form posted from another browser
    resp = await client.post(action, data={"username": "a", "password": "b"})
    assert resp.status_code == 400 and "Cookie not found" in resp.text


async def test_tampered_login_state_rejected(client):
    page = await start_auth(client, challenge=pkce()[1])
    action = form_action(page.text, "auth-form-login")
    head, _, s = action.partition("s=")
    body, _, mac = s.partition(".")
    resp = await client.post(f"{head}s={body[:-2]}AA.{mac}", data={"username": "a", "password": "b"})
    assert resp.status_code == 400 and "timed out" in resp.text


async def test_registration_policy_and_duplicates(client):
    weak = await register(client, unique_email(), password="short")
    assert weak.status_code == 400 and "12 to 128" in weak.text
    _, email = await signed_in(client)
    client.cookies.clear()
    dup = await register(client, email.upper())
    assert dup.status_code == 400 and "already exists" in dup.text


async def test_client_credentials(client):
    ok = await client.post(f"{OIDC}/token", data={"grant_type": "client_credentials"},
                           auth=("lokoon-iam-management-api", IAM_SECRET))
    body = ok.json()
    assert ok.status_code == 200 and "refresh_token" not in body
    claims = claims_of(body["access_token"])
    assert "lokoon-iam-management-api" in claims["aud"]
    assert claims["preferred_username"] == "service-account-lokoon-iam-management-api"
    wrong = await client.post(f"{OIDC}/token", data={
        "grant_type": "client_credentials", "client_id": "lokoon-iam-management-api",
        "client_secret": "nope"})
    assert wrong.status_code == 401
    public = await client.post(f"{OIDC}/token", data={
        "grant_type": "client_credentials", "client_id": PORTAL})
    assert public.json()["error"] == "unauthorized_client"
    password_grant = await client.post(f"{OIDC}/token", data={
        "grant_type": "password", "client_id": PORTAL, "username": "a", "password": "b"})
    assert password_grant.json()["error"] == "unauthorized_client"


async def test_logout_revokes_session(client):
    tokens, _ = await signed_in(client)
    bad = await client.get(f"{OIDC}/logout", params={
        "id_token_hint": tokens["id_token"], "post_logout_redirect_uri": "https://evil.example/"})
    assert bad.status_code == 400
    # The bare origin is what the account portal sends; it matches the client's "http://localhost:3101/*".
    out = await client.get(f"{OIDC}/logout", params={
        "id_token_hint": tokens["id_token"], "post_logout_redirect_uri": "http://localhost:3101",
        "state": "s"})
    assert out.status_code == 302 and out.headers["location"] == "http://localhost:3101?state=s"
    assert (await refresh(client, tokens["refresh_token"]))["error"] == "invalid_grant"
    info = await client.get(f"{OIDC}/userinfo",
                            headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert info.status_code == 401
    # SSO cookie is gone: the next authorize shows the login form.
    assert (await start_auth(client, challenge=pkce()[1])).status_code == 200


async def test_revoke_endpoint(client):
    tokens, _ = await signed_in(client)
    assert (await client.post(f"{OIDC}/revoke", data={
        "token": tokens["refresh_token"], "client_id": PORTAL})).status_code == 200
    assert (await refresh(client, tokens["refresh_token"]))["error"] == "invalid_grant"


async def test_cors_only_for_registered_origins(client):
    ok = await client.options(f"{OIDC}/token", headers={"Origin": "http://localhost:3101"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:3101"
    evil = await client.options(f"{OIDC}/token", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in evil.headers


async def test_login_page_security_headers(client):
    page = await start_auth(client, challenge=pkce()[1])
    assert page.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
