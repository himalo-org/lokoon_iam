from __future__ import annotations

import jwt
from lokoon_auth.jwks import JWKSCache
from lokoon_auth.models import AuthConfig
from lokoon_auth.validator import JWTValidator

from conftest import (
    APP, APP_ORIGIN, IAM_SECRET, ISSUER, MAX_FAILURES, OIDC, PASSWORD, PORTAL, password_grant, refresh, register,
    signed_in, unique_email,
)


def claims_of(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


async def test_discovery_and_jwks(client):
    d = (await client.get(f"{ISSUER}/.well-known/openid-configuration")).json()
    assert d["issuer"] == ISSUER and d["token_endpoint"] == f"{OIDC}/token"
    # Apps sign in with their own forms: nothing to redirect to.
    assert "authorization_endpoint" not in d and "authorization_code" not in d["grant_types_supported"]
    assert {"password", "urn:lokoon:params:oauth:grant-type:passkey"} <= set(d["grant_types_supported"])
    keys = (await client.get(d["jwks_uri"])).json()["keys"]
    assert keys[0]["alg"] == "RS256" and "d" not in keys[0]  # never publish the private part
    assert (await client.get("/realms/other/.well-known/openid-configuration")).status_code == 404


async def test_no_authorization_endpoint(client):
    r = await client.get(f"{OIDC}/auth", params={"client_id": APP, "response_type": "code"})
    assert r.status_code == 404 and "location" not in r.headers


async def test_sign_up_sign_in_tokens_validate_with_sdk(client):
    tokens, email = await signed_in(client)
    validator = JWTValidator(
        AuthConfig(issuer=ISSUER, jwks_url=f"{OIDC}/certs", audiences=["lokoon-user-service"]),
        jwks_cache=JWKSCache(f"{OIDC}/certs", async_client=client),
    )
    principal = await validator.validate_token(tokens["access_token"])
    assert principal.email == email and "user" in principal.realm_roles
    claims = claims_of(tokens["access_token"])
    assert claims["azp"] == APP and claims["acr"] == "1" and claims["amr"] == ["pwd"]
    # Audiences: the scopes' built-in APIs plus the app's own `audiences` attribute.
    assert set(claims["aud"]) == {"lokoon-user-service", "lokoon-iam-management-api", "conformance-api"}
    assert {"openid", "users:read", "profile"} <= set(claims["scope"].split())
    assert "lokoon-roles" not in claims["scope"]
    assert claims_of(tokens["id_token"])["aud"] == APP

    info = await client.get(f"{OIDC}/userinfo",
                            headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert info.status_code == 200 and info.json()["email"] == email
    assert (await client.get(f"{OIDC}/userinfo", headers={
        "Authorization": f"Bearer {tokens['id_token']}"})).status_code == 401


async def test_each_sign_in_is_its_own_session(client):
    first, email = await signed_in(client)
    again = await password_grant(client, email.upper(), client_id=APP)
    assert again.status_code == 200
    assert claims_of(again.json()["access_token"])["sid"] != claims_of(first["access_token"])["sid"]


async def test_refresh_rotation_and_reuse_detection(client):
    tokens, _ = await signed_in(client)
    r1 = await refresh(client, tokens["refresh_token"])
    assert r1["refresh_token"] != tokens["refresh_token"] and r1["refresh_expires_in"] > 0
    # Replaying the old token revokes the whole family, including the new one.
    assert (await refresh(client, tokens["refresh_token"]))["error"] == "invalid_grant"
    assert (await refresh(client, r1["refresh_token"]))["error"] == "invalid_grant"


async def test_refresh_token_bound_to_client(client):
    tokens, _ = await signed_in(client)
    other = await refresh(client, tokens["refresh_token"], client_id=PORTAL)
    assert other["error"] == "invalid_grant"


async def test_lockout_after_failures(client):
    _, email = await signed_in(client)
    generic = {"error": "invalid_grant", "error_description": "Invalid user credentials"}
    for _ in range(MAX_FAILURES):
        assert (await password_grant(client, email, "Wrong-password-1!", client_id=APP)).json() == generic
    # Same answer once locked, and for unknown accounts: lockout isn't disclosed.
    assert (await password_grant(client, email, client_id=APP)).json() == generic
    assert (await password_grant(client, unique_email(), client_id=APP)).json() == generic


async def test_registration_policy_and_duplicates(client):
    weak = await register(client, unique_email(), password="short")
    assert weak.status_code == 400 and "12 to 128" in weak.text
    _, email = await signed_in(client)
    dup = await register(client, email.upper())
    assert dup.status_code == 409 and dup.json()["error"] == "account_exists"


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


async def test_logout_ends_the_session_without_redirect(client):
    tokens, _ = await signed_in(client)
    redirect = await client.post(f"{OIDC}/logout", data={
        "id_token_hint": tokens["id_token"], "post_logout_redirect_uri": APP_ORIGIN})
    assert redirect.status_code == 400 and "location" not in redirect.headers
    assert (await client.post(f"{OIDC}/logout", data={"id_token_hint": "garbage"})).status_code == 400
    out = await client.post(f"{OIDC}/logout", data={"id_token_hint": tokens["id_token"]})
    assert out.status_code == 204
    assert (await refresh(client, tokens["refresh_token"]))["error"] == "invalid_grant"
    info = await client.get(f"{OIDC}/userinfo",
                            headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert info.status_code == 401


async def test_revoke_endpoint(client):
    tokens, _ = await signed_in(client)
    assert (await client.post(f"{OIDC}/revoke", data={
        "token": tokens["refresh_token"], "client_id": APP})).status_code == 200
    assert (await refresh(client, tokens["refresh_token"]))["error"] == "invalid_grant"


async def test_cors_only_for_registered_origins(client):
    ok = await client.options(f"{OIDC}/token", headers={"Origin": APP_ORIGIN})
    assert ok.headers.get("access-control-allow-origin") == APP_ORIGIN
    evil = await client.options(f"{OIDC}/token", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in evil.headers


async def test_email_link_pages_security_headers(client):
    page = await client.get(f"{ISSUER}/login-actions/action-token", params={"key": "x"})
    assert page.status_code == 400
    assert page.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
