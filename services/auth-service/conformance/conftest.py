"""Black-box conformance suite: runs against a live auth-service (default http://localhost:8005).

These pin the contract the SDKs, portals and registered apps rely on, independent of the
implementation language. Apps sign in with their own forms: there are no redirects.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import re
import secrets
import struct
import time
from collections.abc import AsyncIterator

import httpx
import pytest

BASE = os.environ.get("AUTH_BASE_URL", "http://localhost:8005").rstrip("/")
ISSUER = f"{BASE}/realms/lokoon"
OIDC = f"{ISSUER}/protocol/openid-connect"
PORTAL = "lokoon-account-portal"  # built in: the only client whose tokens may call the account API
# A product as a developer registers it with an admin account: no redirect URLs, just its origin.
APP = "conformance-app"
APP_ORIGIN = "http://localhost:3101"
PASSWORD = "Correct-Horse-9-Battery"
MAX_FAILURES = int(os.environ.get("LOGIN_MAX_FAILURES", "5"))
MAILPIT = os.environ.get("MAILPIT_URL", "http://localhost:8026")
PLATFORM_SECRET = os.environ.get("AUTH_PLATFORM_ADMIN_SECRET", "dev_platform_admin_secret_change_me")
IAM_SECRET = os.environ.get("AUTH_CLIENT_IAM_MGMT_API_SECRET", "dev_iam_mgmt_api_secret_change_me")


@pytest.fixture(scope="session", autouse=True)
def registered_app() -> None:
    """Registers APP (public) through the Admin API, the way the admin console does."""
    with httpx.Client() as c:
        tok = c.post(f"{BASE}/realms/master/protocol/openid-connect/token", data={"grant_type": "client_credentials"},
                     auth=("lokoon-platform-admin", PLATFORM_SECRET))
        assert tok.status_code == 200, tok.text
        headers = {"Authorization": f"Bearer {tok.json()['access_token']}"}
        resp = c.post(f"{BASE}/admin/realms/lokoon/clients", headers=headers, json={
            "clientId": APP, "publicClient": True, "standardFlowEnabled": True, "webOrigins": [APP_ORIGIN],
            "defaultClientScopes": ["basic", "profile", "email", "web-origins", "lokoon-roles", "lokoon-identity",
                                    "aud-users", "aud-iam", "users:read", "users:write"],
            "optionalClientScopes": ["offline_access", "phone"],
            "attributes": {"audiences": ["conformance-api"]},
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


async def password_grant(c: httpx.AsyncClient, username: str, password: str = PASSWORD,
                         client_id: str = PORTAL, **extra) -> httpx.Response:
    """An app's own sign-in form."""
    return await c.post(f"{OIDC}/token", data={"grant_type": "password", "client_id": client_id,
                                               "username": username, "password": password,
                                               "scope": "openid", **extra})


async def register(c: httpx.AsyncClient, email: str, password: str = PASSWORD, *, username: str = "",
                   verify: bool = True) -> httpx.Response:
    """An app's own sign-up form; with `verify`, then opens the mailed link like the user would."""
    body = {"email": email, "password": password, "firstName": "Ada", "lastName": "Lovelace"}
    if username:
        body["username"] = username
    resp = await c.post(f"{ISSUER}/login-actions/register", json=body)
    if verify and resp.status_code == 201 and resp.json().get("verify_email"):
        await follow_mail_link(c, await mail_link(email, "Verify your email"))
    return resp


async def signed_in(c: httpx.AsyncClient, client_id: str = APP) -> tuple[dict, str]:
    """Sign up a fresh user and sign in to `client_id`; return (token response, email)."""
    email = unique_email()
    assert (await register(c, email)).status_code == 201
    tokens = await password_grant(c, email, client_id=client_id)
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
