"""Passkeys (driven by a software authenticator) and identity brokering (a second realm plays the
upstream OIDC provider, the same way Google/Microsoft/Apple are wired)."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import re
import secrets

import cbor2
import httpx
import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from conftest import (
    BASE, ISSUER, PASSWORD, PORTAL_CB, admin_token, create_user, exchange, form_action, link, login, pkce, query,
    start_auth,
)


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def options(page: str) -> dict:
    raw = re.search(r'<script type="application/json" id="webauthn-options">(.*?)</script>', page, re.S).group(1)
    return json.loads(raw.replace("<\\/", "</"))


class SoftAuthenticator:
    """A passkey authenticator (ES256, 'none' attestation, user verification) in software."""

    def __init__(self, origin: str) -> None:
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


def issued_code(resp: httpx.Response) -> bool:
    loc = resp.headers.get("location", "")
    return resp.status_code in (302, 303) and loc.startswith(PORTAL_CB) and "code=" in loc


def claims_of(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


async def test_passkey_register_then_passwordless_login(client):
    h = await admin_token(client)
    _, username = await create_user(client, h)
    assert issued_code(await login(client, username, PASSWORD, challenge=pkce()[1]))

    authn = SoftAuthenticator(BASE)
    page = await client.get(f"{ISSUER}/account/console/passkey")
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    action = form_action(page.text, "webauthn-form")
    # Discoverable credential required, or username-less passkey sign-in fails on security keys.
    assert options(page.text)["publicKey"]["authenticatorSelection"]["residentKey"] == "required"
    done = await client.post(action, data={"csrf": csrf, "userLabel": "laptop",
                                           "credential": json.dumps(authn.create(options(page.text)))})
    assert done.status_code == 303 and "done=passkey" in done.headers["location"]

    # Fresh browser, no username or password: the passkey alone signs in (and counts as MFA).
    async with httpx.AsyncClient(base_url=BASE, timeout=30) as fresh:
        verifier, challenge = pkce()
        login_page = await start_auth(fresh, challenge=challenge)
        pk_page = await fresh.get(link(login_page.text, "login-actions/passkey"))
        result = await fresh.post(form_action(pk_page.text, "webauthn-form"),
                                  data={"credential": json.dumps(authn.get(options(pk_page.text)))})
        assert issued_code(result), result.text[:300]
        tokens = (await exchange(fresh, query(result.headers["location"])["code"], verifier)).json()
        claims = claims_of(tokens["access_token"])
        assert claims["amr"] == ["hwk"] and claims["acr"] == "2"

    # A forged assertion (different key, same credential id) is refused.
    async with httpx.AsyncClient(base_url=BASE, timeout=30) as attacker:
        forged = SoftAuthenticator(BASE)
        forged.cred_id, forged.user_handle = authn.cred_id, authn.user_handle
        login_page = await start_auth(attacker, challenge=pkce()[1])
        pk_page = await attacker.get(link(login_page.text, "login-actions/passkey"))
        bad = await attacker.post(form_action(pk_page.text, "webauthn-form"),
                                  data={"credential": json.dumps(forged.get(options(pk_page.text)))})
        assert bad.status_code == 401

    # As second factor: the user now has a passkey, so password login asks for it.
    async with httpx.AsyncClient(base_url=BASE, timeout=30) as second:
        resp = await login(second, username, PASSWORD, challenge=pkce()[1])
        assert resp.status_code == 200 and "Use a passkey" in resp.text
        pk_page = await second.get(link(resp.text, "login-actions/passkey"))
        ok = await second.post(form_action(pk_page.text, "webauthn-form"),
                               data={"credential": json.dumps(authn.get(options(pk_page.text)))})
        assert issued_code(ok)


async def test_brokered_login_through_upstream_oidc_provider(client):
    h = await admin_token(client)
    upstream = f"up-{secrets.token_hex(3)}"
    alias = f"idp-{secrets.token_hex(3)}"
    assert (await client.post(f"{BASE}/admin/realms", headers=h, json={"realm": upstream})).status_code == 201
    endpoint = f"{BASE}/realms/lokoon/broker/{alias}/endpoint"
    assert (await client.post(f"{BASE}/admin/realms/{upstream}/clients", headers=h, json={
        "clientId": "lokoon-broker", "secret": "broker-secret-0123456789", "redirectUris": [endpoint],
    })).status_code == 201
    _, up_user = await create_user(client, h, realm=upstream)
    up_oidc = f"{BASE}/realms/{upstream}/protocol/openid-connect"
    created = await client.post(f"{BASE}/admin/realms/lokoon/identity-provider/instances", headers=h, json={
        "alias": alias, "providerId": "oidc", "displayName": "Upstream Corp", "enabled": True,
        "config": {"clientId": "lokoon-broker", "clientSecret": "broker-secret-0123456789",
                   "issuer": f"{BASE}/realms/{upstream}", "authorizationUrl": f"{up_oidc}/auth",
                   "tokenUrl": f"{up_oidc}/token", "userInfoUrl": f"{up_oidc}/userinfo"}})
    assert created.status_code == 201, created.text
    rep = (await client.get(f"{BASE}/admin/realms/lokoon/identity-provider/instances/{alias}", headers=h)).json()
    assert rep["config"]["clientSecret"] == "**********"

    try:
        verifier, challenge = pkce()
        page = await start_auth(client, challenge=challenge)
        assert "Upstream Corp" in page.text
        to_upstream = await client.get(link(page.text, f"/broker/{alias}/login"))
        assert to_upstream.status_code == 302 and to_upstream.headers["location"].startswith(f"{up_oidc}/auth")
        up_page = await client.get(to_upstream.headers["location"])
        back = await client.post(form_action(up_page.text, "auth-form-login"),
                                 data={"username": up_user, "password": PASSWORD})
        assert back.status_code == 303 and back.headers["location"].startswith(endpoint)
        done = await client.get(back.headers["location"])
        assert issued_code(done), done.text[:400]
        tokens = (await exchange(client, query(done.headers["location"])["code"], verifier)).json()
        claims = claims_of(tokens["access_token"])
        assert claims["amr"] == ["fed"] and claims["email"] == f"{up_user}@example.com"
        linked = (await client.get(f"{BASE}/realms/lokoon/account/linked-accounts",
                                   headers={"Authorization": f"Bearer {tokens['access_token']}"})).json()
        assert any(a["providerAlias"] == alias and a["connected"] for a in linked)

        # Second time: same linked account, no duplicate user.
        async with httpx.AsyncClient(base_url=BASE, timeout=30) as again:
            page = await start_auth(again, challenge=pkce()[1])
            up = await again.get((await again.get(link(page.text, f"/broker/{alias}/login"))).headers["location"])
            back = await again.post(form_action(up.text, "auth-form-login"), data={"username": up_user, "password": PASSWORD})
            assert issued_code(await again.get(back.headers["location"]))
        found = (await client.get(f"{BASE}/admin/realms/lokoon/users", headers=h,
                                  params={"email": f"{up_user}@example.com"})).json()
        assert len(found) == 1
        # A forged callback (state not from this browser) is refused.
        forged = await client.get(endpoint, params={"code": "x", "state": "bogus.sig"})
        assert forged.status_code == 400 and "expired" in html.unescape(forged.text)
    finally:
        await client.delete(f"{BASE}/admin/realms/lokoon/identity-provider/instances/{alias}", headers=h)
        await client.delete(f"{BASE}/admin/realms/{upstream}", headers=h)
