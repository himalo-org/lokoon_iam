"""Passkeys from apps' own forms, driven by a software authenticator. The stack runs with
WEBAUTHN_ORIGINS=http://localhost:3101 (APP_ORIGIN): the app's page is where the browser runs the
ceremony, so that is the origin the authenticator signs."""

from __future__ import annotations

import base64
import hashlib
import json
import os

import cbor2
import httpx
import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from conftest import (
    APP, APP_ORIGIN, BASE, ISSUER, OIDC, PASSWORD, PORTAL, admin_token, create_user, password_grant,
)

PASSKEY_GRANT = "urn:lokoon:params:oauth:grant-type:passkey"


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class SoftAuthenticator:
    """A passkey authenticator (ES256, 'none' attestation, user verification) in software."""

    def __init__(self, origin: str = APP_ORIGIN) -> None:
        self.origin = origin
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = os.urandom(16)
        self.user_handle = b""
        self.count = 0

    def _client_data(self, typ: str, challenge: str) -> bytes:
        return json.dumps({"type": typ, "challenge": challenge, "origin": self.origin,
                           "crossOrigin": False}).encode()

    def create(self, opts: dict) -> dict:
        pk = opts["publicKey"]
        self.rp_id = pk["rp"]["id"]
        self.user_handle = unb64u(pk["user"]["id"])
        nums = self.key.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")})
        auth_data = (hashlib.sha256(self.rp_id.encode()).digest() + bytes([0x45]) + (0).to_bytes(4, "big")
                     + bytes(16) + len(self.cred_id).to_bytes(2, "big") + self.cred_id + cose)
        att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {"id": b64u(self.cred_id), "rawId": b64u(self.cred_id), "type": "public-key", "extensions": {},
                "response": {"attestationObject": b64u(att),
                             "clientDataJSON": b64u(self._client_data("webauthn.create", pk["challenge"])),
                             "transports": ["internal"]}}

    def get(self, opts: dict) -> dict:
        pk = opts["publicKey"]
        self.count += 1
        auth_data = hashlib.sha256(pk["rpId"].encode()).digest() + bytes([0x05]) + self.count.to_bytes(4, "big")
        cdj = self._client_data("webauthn.get", pk["challenge"])
        sig = self.key.sign(auth_data + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": b64u(self.cred_id), "rawId": b64u(self.cred_id), "type": "public-key", "extensions": {},
                "response": {"authenticatorData": b64u(auth_data), "clientDataJSON": b64u(cdj),
                             "signature": b64u(sig), "userHandle": b64u(self.user_handle)}}


def claims_of(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


async def add_passkey(c: httpx.AsyncClient, token: str, authn: SoftAuthenticator) -> httpx.Response:
    url = f"{ISSUER}/account/passkey"
    bearer = {"Authorization": f"Bearer {token}"}
    start = await c.post(url, headers=bearer, json={"current_password": PASSWORD})
    assert start.status_code == 200, start.text
    body = start.json()
    # Discoverable credential required, or username-less passkey sign-in fails on security keys.
    assert body["options"]["publicKey"]["authenticatorSelection"]["residentKey"] == "required"
    return await c.post(url, headers=bearer, json={"passkey_state": body["passkey_state"], "label": "laptop",
                                                   "credential": authn.create(body["options"])})


async def passkey_sign_in(c: httpx.AsyncClient, authn: SoftAuthenticator, client_id: str = APP) -> httpx.Response:
    opts = (await c.post(f"{ISSUER}/login-actions/passkey")).json()
    return await c.post(f"{OIDC}/token", data={
        "grant_type": PASSKEY_GRANT, "client_id": client_id, "scope": "openid",
        "passkey_state": opts["passkey_state"], "passkey_credential": json.dumps(authn.get(opts["options"]))})


async def test_passkey_added_in_the_app_then_passwordless_sign_in(client):
    _, username = await create_user(client, await admin_token(client))
    token = (await password_grant(client, username)).json()["access_token"]
    authn = SoftAuthenticator()
    # Adding one needs the current password, not just the access token.
    no_pw = await client.post(f"{ISSUER}/account/passkey", headers={"Authorization": f"Bearer {token}"}, json={})
    assert no_pw.status_code == 403
    assert (await add_passkey(client, token, authn)).status_code == 201

    # No username or password: the passkey alone signs in (and counts as MFA).
    result = await passkey_sign_in(client, authn)
    assert result.status_code == 200, result.text
    claims = claims_of(result.json()["access_token"])
    assert claims["amr"] == ["hwk"] and claims["acr"] == "2" and claims["azp"] == APP

    # One challenge, one sign-in: a captured answer can't be replayed (signature counters are often 0).
    opts = (await client.post(f"{ISSUER}/login-actions/passkey")).json()
    answer = {"grant_type": PASSKEY_GRANT, "client_id": APP, "passkey_state": opts["passkey_state"],
              "passkey_credential": json.dumps(authn.get(opts["options"]))}
    assert (await client.post(f"{OIDC}/token", data=answer)).status_code == 200
    assert (await client.post(f"{OIDC}/token", data=answer)).json()["error"] == "invalid_grant"

    # A forged assertion (different key, same credential id) is refused, generically.
    forged = SoftAuthenticator()
    forged.cred_id, forged.user_handle = authn.cred_id, authn.user_handle
    bad = await passkey_sign_in(client, forged)
    assert bad.status_code == 400 and bad.json()["error"] == "invalid_grant"
    # A page on an origin that isn't listed can't use it either.
    elsewhere = SoftAuthenticator("https://evil.example")
    elsewhere.key, elsewhere.cred_id, elsewhere.user_handle = authn.key, authn.cred_id, authn.user_handle
    elsewhere.count = authn.count + 10
    assert (await passkey_sign_in(client, elsewhere)).json()["error"] == "invalid_grant"

    # As second factor: the password alone no longer signs in; the app offers the passkey.
    pending = (await password_grant(client, username, client_id=APP)).json()
    assert pending["error"] == "mfa_required" and pending["passkey_available"] is True

    # Listed in the account API.
    bearer = {"Authorization": f"Bearer {token}"}
    creds = (await client.get(f"{ISSUER}/account/credentials", headers=bearer)).json()
    pk = next(c for c in creds if c["type"] == "webauthn-passwordless")["userCredentialMetadatas"]
    assert [m["credential"]["userLabel"] for m in pk] == ["laptop"]


async def test_admin_required_passkey_is_created_during_sign_in(client):
    h = await admin_token(client)
    _, username = await create_user(client, h, requiredActions=["webauthn-register-passwordless"])
    pending = (await password_grant(client, username, client_id=APP)).json()
    assert pending["required_actions"] == ["webauthn-register-passwordless"]
    authn = SoftAuthenticator()
    done = await password_grant(client, username, client_id=APP, passkey_state=pending["passkey_state"],
                                passkey_credential=json.dumps(authn.create(pending["passkey_options"])))
    assert done.status_code == 200, done.text
    assert set(claims_of(done.json()["access_token"])["amr"]) == {"pwd", "hwk"}
    # Done: the passkey now signs in on its own.
    assert (await passkey_sign_in(client, authn)).status_code == 200


async def test_passkey_options_are_cors_enabled_and_realm_scoped(client):
    url = f"{ISSUER}/login-actions/passkey"
    pre = await client.options(url, headers={"Origin": APP_ORIGIN, "Access-Control-Request-Method": "POST"})
    assert pre.headers.get("access-control-allow-origin") == APP_ORIGIN
    assert (await client.post(f"{BASE}/realms/no-such-realm/login-actions/passkey")).status_code == 404
    garbage = await client.post(f"{OIDC}/token", data={"grant_type": PASSKEY_GRANT, "client_id": PORTAL,
                                                       "passkey_state": "x", "passkey_credential": "{}"})
    assert garbage.json()["error"] == "invalid_grant"
