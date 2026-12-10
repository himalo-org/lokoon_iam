"""Social sign-in from the app's own page: Google, Apple, Microsoft (ID tokens) and GitHub (popup code).

The fake providers (sms_sink.py) serve the JWKS these tests sign with and GitHub's endpoints. The
stack runs auth-service with SOCIAL_*_JWKS_URL / SOCIAL_GITHUB_*_URL pointing at them.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time

import httpx
import jwt
import pytest
from conftest import (
    APP,
    ISSUER,
    OIDC,
    PORTAL,
    admin_token,
    create_user,
    password_grant,
    totp,
    unique_email,
)
from cryptography.hazmat.primitives.asymmetric import rsa

FAKE = os.environ.get("SMS_SINK_URL", "http://localhost:8028")
GOOGLE = "conf-google-web"
MS_CONSUMER = "9188040d-6c67-4c5b-b112-36a304b66dad"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def claims(token: str) -> dict:
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


@pytest.fixture(scope="module", autouse=True)
def providers_keys() -> None:
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
    jwk.update(kid="k1", use="sig", alg="RS256")
    httpx.post(f"{FAKE}/jwks", json={"keys": [jwk]}).raise_for_status()


def id_token(iss: str, aud: str, nonce: str, key=KEY, **extra) -> str:
    now = int(time.time())
    body = {"iss": iss, "aud": aud, "sub": secrets.token_hex(8), "iat": now, "exp": now + 300,
            "nonce": nonce, **extra}
    return jwt.encode(body, key, algorithm="RS256", headers={"kid": "k1"})


async def start(c: httpx.AsyncClient) -> tuple[str, str]:
    r = await c.post(f"{ISSUER}/login-actions/social")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store", r.text
    return r.json()["nonce"], r.json()["social_state"]


async def social(c: httpx.AsyncClient, provider: str, state: str, client_id: str = PORTAL,
                 **extra) -> httpx.Response:
    return await c.post(f"{OIDC}/token", data={"grant_type": "urn:lokoon:params:oauth:grant-type:social",
                                               "client_id": client_id, "scope": "openid profile email",
                                               "provider": provider, "social_state": state, **extra})


async def google(c: httpx.AsyncClient, **extra) -> tuple[httpx.Response, str, str]:
    """Sign in with a fresh Google identity; returns (answer, its sub, its email)."""
    nonce, state = await start(c)
    email = extra.pop("email", unique_email())
    tok = id_token("https://accounts.google.com", GOOGLE, nonce, email=email, email_verified=True,
                   given_name="Grace", family_name="Hopper", **extra)
    return await social(c, "google", state, id_token=tok), claims(tok)["sub"], email


async def test_options_list_the_providers(client):
    opts = (await client.get(f"{ISSUER}/login-actions/sign-in-options")).json()
    assert opts["socialProviders"] == {"google": GOOGLE, "apple": "conf-apple", "microsoft": "conf-ms",
                                       "github": "conf-gh"}
    disc = (await client.get(f"{ISSUER}/.well-known/openid-configuration")).json()
    assert "urn:lokoon:params:oauth:grant-type:social" in disc["grant_types_supported"]


async def test_google_creates_an_account_then_signs_in_to_it(client):
    first, sub, email = await google(client)
    assert first.status_code == 200, first.text
    at = claims(first.json()["access_token"])
    assert at["amr"] == ["fed"] and at["email"] == email and at["email_verified"] is True
    assert at["given_name"] == "Grace" and at["preferred_username"].startswith("user-")
    # Same Google account again (new nonce, the issuer's other form): the same Lokoon account.
    nonce, state = await start(client)
    tok = id_token("accounts.google.com", GOOGLE, nonce, sub=sub, email=email, email_verified=True)
    again = await social(client, "google", state, client_id=APP, id_token=tok)
    assert again.status_code == 200 and claims(again.json()["access_token"])["sub"] == at["sub"]


async def test_state_works_once_and_tokens_must_be_genuine(client):
    nonce, state = await start(client)
    tok = id_token("https://accounts.google.com", GOOGLE, nonce, email=unique_email(), email_verified=True)
    assert (await social(client, "google", state, id_token=tok)).status_code == 200
    replay = await social(client, "google", state, id_token=tok)
    assert replay.status_code == 400 and replay.json()["error"] == "invalid_grant"

    async def refused(**kw) -> None:
        nonce, state = await start(client)
        args = {"iss": "https://accounts.google.com", "aud": GOOGLE, "nonce": nonce, **kw}
        r = await social(client, "google", state, id_token=id_token(**args))
        assert r.status_code == 400 and r.json()["error"] == "invalid_grant", (kw, r.text)

    await refused(key=OTHER_KEY)                     # not signed by Google
    await refused(aud="someone-elses-app")           # issued to another app
    await refused(iss="https://evil.example")
    await refused(nonce="from-another-sign-in")      # replayed from elsewhere
    await refused(exp=int(time.time()) - 600)
    forged_state = await social(client, "google", "x.y", id_token="a.b.c")
    assert forged_state.status_code == 400
    nope = await social(client, "myspace", (await start(client))[1])
    assert nope.json()["error"] == "unsupported_provider"


async def test_verified_email_links_the_existing_account(client):
    headers = await admin_token(client)
    user_id, username = await create_user(client, headers)
    email = f"{username}@example.com"
    resp, _, _ = await google(client, email=email.upper())
    assert resp.status_code == 200, resp.text
    assert claims(resp.json()["access_token"])["sub"] == user_id
    bearer = {"Authorization": f"Bearer {resp.json()['access_token']}"}
    linked = (await client.get(f"{ISSUER}/account/linked-accounts", headers=bearer)).json()
    assert {"provider": "google", "connected": True, "linkedAs": email} in linked
    # The password still works, and unlinking is allowed (the password remains).
    assert (await password_grant(client, username)).status_code == 200
    assert (await client.delete(f"{ISSUER}/account/linked-accounts/google", headers=bearer)).status_code == 204


async def test_unverified_email_never_takes_over_an_account(client):
    headers = await admin_token(client)
    _, username = await create_user(client, headers)
    nonce, state = await start(client)
    # A work tenant's email is whatever its admin typed: not proof of owning the address.
    tok = id_token("https://login.microsoftonline.com/t-evil/v2.0", "conf-ms", nonce, tid="t-evil",
                   email=f"{username}@example.com")
    r = await social(client, "microsoft", state, id_token=tok)
    assert r.status_code == 400 and r.json()["error"] == "account_exists"


async def test_unconfirmed_account_is_not_linked(client):
    """Pre-hijacking: someone registered the victim's address with their own password. The real
    owner's Google sign-in must not link to (and so hand over) that account."""
    headers = await admin_token(client)
    _, username = await create_user(client, headers, emailVerified=False)
    resp, _, _ = await google(client, email=f"{username}@example.com")
    assert resp.status_code == 400 and resp.json()["error"] == "account_exists", resp.text
    # Still unconfirmed: the password alone doesn't get in until the email link is opened.
    assert (await password_grant(client, username)).json()["error"] == "action_required"


async def test_microsoft_personal_and_apple_hashed_nonce(client):
    nonce, state = await start(client)
    tok = id_token(f"https://login.microsoftonline.com/{MS_CONSUMER}/v2.0", "conf-ms", nonce,
                   tid=MS_CONSUMER, email=unique_email(), name="Alan Turing")
    r = await social(client, "microsoft", state, id_token=tok)
    assert r.status_code == 200, r.text
    assert claims(r.json()["access_token"])["family_name"] == "Turing"

    # Apple's native sheet: SHA-256 of the nonce in the token, the name only from the app.
    nonce, state = await start(client)
    hashed = hashlib.sha256(nonce.encode()).hexdigest()
    tok = id_token("https://appleid.apple.com", "conf-apple", hashed, email=unique_email(),
                   email_verified="true")
    r = await social(client, "apple", state, id_token=tok, first_name="Ada", last_name="Lovelace")
    assert r.status_code == 200, r.text
    assert claims(r.json()["access_token"])["name"] == "Ada Lovelace"


async def test_github_popup_code(client):
    gh_id = int.from_bytes(secrets.token_bytes(4), "big")
    email = unique_email()
    (await client.post(f"{FAKE}/github-user", json={
        "user": {"id": gh_id, "login": "octo", "name": "Mona Lisa"},
        "emails": [{"email": "old@example.com", "primary": False, "verified": True},
                   {"email": email, "primary": True, "verified": True}]})).raise_for_status()
    _, state = await start(client)
    r = await social(client, "github", state, code="good-1", redirect_uri="http://localhost:3101/cb")
    assert r.status_code == 200, r.text
    at = claims(r.json()["access_token"])
    assert at["email"] == email and at["given_name"] == "Mona"
    _, state = await start(client)
    bad = await social(client, "github", state, code="stolen", redirect_uri="http://localhost:3101/cb")
    assert bad.status_code == 400 and bad.json()["error"] == "invalid_grant"


async def test_second_factor_still_applies(client):
    headers = await admin_token(client)
    _, username = await create_user(client, headers, roles=("security_admin",))
    email = f"{username}@example.com"
    # An admin: Google alone isn't enough, the account must set up an authenticator first.
    nonce, state = await start(client)
    tok = id_token("https://accounts.google.com", GOOGLE, nonce, email=email, email_verified=True)
    enroll = await social(client, "google", state, id_token=tok)
    assert enroll.status_code == 400 and enroll.json()["error"] == "action_required", enroll.text
    secret = enroll.json()["totp_secret"]
    # The same state and token again, now with the code: the state is only used up on success.
    done = await social(client, "google", state, id_token=tok, totp_secret=secret, otp=totp(secret))
    assert done.status_code == 200, done.text
    assert claims(done.json()["access_token"])["amr"] == ["fed", "otp"]

    nonce, state = await start(client)
    tok = id_token("https://accounts.google.com", GOOGLE, nonce, sub=claims(tok)["sub"], email=email,
                   email_verified=True)
    ask = await social(client, "google", state, id_token=tok)
    assert ask.json()["error"] == "mfa_required"
    ok = await social(client, "google", state, id_token=tok, otp=totp(secret, 1))
    assert ok.status_code == 200, ok.text


async def test_only_sign_in_method_cannot_be_unlinked(client):
    resp, _, _ = await google(client)
    bearer = {"Authorization": f"Bearer {resp.json()['access_token']}"}
    r = await client.delete(f"{ISSUER}/account/linked-accounts/google", headers=bearer)
    assert r.status_code == 409 and r.json()["error"] == "only_sign_in_method"


async def test_cors_for_app_pages(client):
    r = await client.options(f"{ISSUER}/login-actions/social", headers={
        "Origin": "http://localhost:3101", "Access-Control-Request-Method": "POST"})
    assert r.headers.get("access-control-allow-origin") == "http://localhost:3101"
