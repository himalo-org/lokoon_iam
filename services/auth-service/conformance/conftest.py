"""Black-box conformance suite: runs against a live auth-service (default http://localhost:8005).

These pin the contract the SDKs, portals and Places/Events adapters rely on, independent of
the implementation language.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import html
import os
import re
import secrets
import struct
import time
from collections.abc import AsyncIterator
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

BASE = os.environ.get("AUTH_BASE_URL", "http://localhost:8005").rstrip("/")
ISSUER = f"{BASE}/realms/lokoon"
OIDC = f"{ISSUER}/protocol/openid-connect"
PORTAL = "lokoon-account-portal"  # built-in: signs in with its own form, no redirects
# Redirect sign-in is only for apps registered through the Admin API; the suite registers this one.
APP = "conformance-redirect-app"
PORTAL_CB = "http://localhost:3101/auth/callback"
APP_SCHEME_CB = "lokoon-test://auth/callback"
PASSWORD = "Correct-Horse-9-Battery"
MAX_FAILURES = int(os.environ.get("LOGIN_MAX_FAILURES", "5"))
MAILPIT = os.environ.get("MAILPIT_URL", "http://localhost:8026")
PLATFORM_SECRET = os.environ.get("AUTH_PLATFORM_ADMIN_SECRET", "dev_platform_admin_secret_change_me")
IAM_SECRET = os.environ.get("AUTH_CLIENT_IAM_MGMT_API_SECRET", "dev_iam_mgmt_api_secret_change_me")


@pytest.fixture(scope="session", autouse=True)
def redirect_app() -> None:
    """Registers APP (public, PKCE) with the redirect and logout URLs the browser-flow tests use."""
    with httpx.Client() as c:
        tok = c.post(f"{BASE}/realms/master/protocol/openid-connect/token", data={"grant_type": "client_credentials"},
                     auth=("lokoon-platform-admin", PLATFORM_SECRET))
        assert tok.status_code == 200, tok.text
        headers = {"Authorization": f"Bearer {tok.json()['access_token']}"}
        resp = c.post(f"{BASE}/admin/realms/lokoon/clients", headers=headers, json={
            "clientId": APP, "publicClient": True, "standardFlowEnabled": True,
            "redirectUris": [PORTAL_CB, APP_SCHEME_CB, "exp://192.168.1.20:8081/--/auth/callback"], "webOrigins": ["http://localhost:3101"],
            "attributes": {"post.logout.redirect.uris": "http://localhost:3101/*"},
            # The same scopes as the account portal.
            "defaultClientScopes": ["basic", "profile", "email", "web-origins", "lokoon-roles", "lokoon-identity",
                                    "aud-users", "aud-iam", "users:read", "users:write"],
            "optionalClientScopes": ["offline_access", "phone"],
        })
        assert resp.status_code in (201, 409), resp.text


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    # Fresh cookie jar and a distinct client IP per test (the per-IP rate limiter trusts X-Real-IP
    # from private peers, which the Docker host is).
    ip = f"198.18.{secrets.randbelow(256)}.{secrets.randbelow(254) + 1}"
    async with httpx.AsyncClient(base_url=BASE, timeout=30, headers={"X-Real-IP": ip}) as c:
        yield c


def unique_email() -> str:
    return f"conf-{secrets.token_hex(6)}@example.com"


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def form_action(html_text: str, form_id: str) -> str | None:
    """Action URL of <form id=form_id> (attribute order independent)."""
    for tag in re.findall(r"<form[^>]*>", html_text):
        if f'id="{form_id}"' in tag:
            m = re.search(r'action="([^"]+)"', tag)
            return html.unescape(m.group(1)) if m else None
    return None


def link(html_text: str, fragment: str) -> str:
    m = re.search(r'href="([^"]*' + re.escape(fragment) + r'[^"]*)"', html.unescape(html_text))
    assert m, f"no link containing {fragment}"
    return m.group(1)


def query(location: str) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(urlparse(location).query).items()}


def totp(secret: str, step_offset: int = 0) -> str:
    """RFC 6238 keyed on the raw secret string, like auth-service (HmacSHA1, 6 digits, 30 s)."""
    counter = int(time.time()) // 30 + step_offset
    digest = hmac.new(secret.encode(), struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    return f"{(struct.unpack('>I', digest[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


async def mail_link(to: str, subject: str | None = None, timeout: float = 10.0) -> str:
    """Newest action link mailed to `to` (via the test mailpit)."""
    deadline = time.monotonic() + timeout
    async with httpx.AsyncClient(base_url=MAILPIT, timeout=10) as m:
        while time.monotonic() < deadline:
            found = (await m.get("/api/v1/search", params={"query": f'to:"{to}"'})).json()
            for msg in found.get("messages", []):
                if subject and msg["Subject"] != subject:
                    continue
                text = (await m.get(f"/api/v1/message/{msg['ID']}")).json()["Text"]
                urls = re.findall(r"https?://\S+/login-actions/action-token\?key=\S+", text)
                if urls:
                    await m.delete("/api/v1/messages", params={"IDs": msg["ID"]})
                    return urls[0]
            await asyncio.sleep(0.25)
    raise AssertionError(f"no email for {to}")


async def follow_mail_link(c: httpx.AsyncClient, url: str, data: dict | None = None) -> httpx.Response:
    """Email links show a confirm page (link scanners only GET); the browser then POSTs."""
    page = await c.get(url)
    assert page.status_code == 200, page.text[:300]
    return await c.post(url, data=data or {"confirm": "1"})


async def start_auth(c: httpx.AsyncClient, *, client_id: str = APP, redirect: str = PORTAL_CB,
                     scope: str = "openid", challenge: str | None = None, **extra) -> httpx.Response:
    params = {"client_id": client_id, "redirect_uri": redirect, "response_type": "code",
              "scope": scope, "state": "st-1", "nonce": "n-1", **extra}
    if challenge:
        params |= {"code_challenge": challenge, "code_challenge_method": "S256"}
    return await c.get(f"{OIDC}/auth", params=params)


async def register(c: httpx.AsyncClient, email: str, password: str = PASSWORD,
                   challenge: str | None = None, verify: bool = True, username: str = "") -> httpx.Response:
    page = await start_auth(c, challenge=challenge or pkce()[1])
    reg = await c.get(link(page.text, "login-actions/registration"))
    resp = await c.post(form_action(reg.text, "auth-register-form"), data={
        "email": email, "firstName": "Ada", "lastName": "Lovelace",
        "password": password, "password-confirm": password, "username": username})
    if not verify or resp.status_code != 302 or "execution=VERIFY_EMAIL" not in resp.headers["location"]:
        return resp
    # Verify the address with the mailed link in the same browser: the login then completes.
    return await follow_mail_link(c, await mail_link(email, "Verify email"))


async def login(c: httpx.AsyncClient, username: str, password: str, *,
                challenge: str, **auth_kwargs) -> httpx.Response:
    page = await start_auth(c, challenge=challenge, **auth_kwargs)
    assert page.status_code == 200, page.text
    return await c.post(form_action(page.text, "auth-form-login"),
                        data={"username": username, "password": password})


async def exchange(c: httpx.AsyncClient, code: str, verifier: str,
                   redirect: str = PORTAL_CB, client_id: str = APP) -> httpx.Response:
    return await c.post(f"{OIDC}/token", data={
        "grant_type": "authorization_code", "code": code, "redirect_uri": redirect,
        "client_id": client_id, "code_verifier": verifier})


async def signed_in(c: httpx.AsyncClient) -> tuple[dict, str]:
    """Register a fresh user (creates an SSO session); return (token response, email)."""
    email = unique_email()
    verifier, challenge = pkce()
    resp = await register(c, email=email, challenge=challenge)
    assert resp.status_code == 303, resp.text
    tokens = await exchange(c, query(resp.headers["location"])["code"], verifier)
    assert tokens.status_code == 200, tokens.text
    return tokens.json(), email


async def admin_token(c: httpx.AsyncClient, *, realm: str = "master", client_id: str = "lokoon-platform-admin",
                      secret: str | None = None) -> dict[str, str]:
    resp = await c.post(f"{BASE}/realms/{realm}/protocol/openid-connect/token",
                        data={"grant_type": "client_credentials"},
                        auth=(client_id, secret or PLATFORM_SECRET))
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


async def create_user(c: httpx.AsyncClient, headers: dict, *, realm: str = "lokoon", roles: tuple = (),
                      password: str = PASSWORD, **fields) -> tuple[str, str]:
    username = fields.pop("username", f"conf-{secrets.token_hex(5)}")
    body = {"username": username, "email": f"{username}@example.com", "emailVerified": True, "enabled": True,
            "firstName": "Conf", "lastName": "User",
            "credentials": [{"type": "password", "value": password, "temporary": False}], **fields}
    resp = await c.post(f"{BASE}/admin/realms/{realm}/users", headers=headers, json=body)
    assert resp.status_code == 201, resp.text
    user_id = resp.headers["location"].rsplit("/", 1)[-1]
    if roles:
        reps = [(await c.get(f"{BASE}/admin/realms/{realm}/roles/{r}", headers=headers)).json() for r in roles]
        r = await c.post(f"{BASE}/admin/realms/{realm}/users/{user_id}/role-mappings/realm", headers=headers, json=reps)
        assert r.status_code == 204, r.text
    return user_id, username


async def refresh(c: httpx.AsyncClient, token: str, client_id: str = APP) -> dict:
    return (await c.post(f"{OIDC}/token", data={
        "grant_type": "refresh_token", "refresh_token": token, "client_id": client_id})).json()
