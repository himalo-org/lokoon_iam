"""Live check: privileged realm roles cannot finish a browser login without MFA.

Drives the real Keycloak `lokoon-browser` flow (form login with PKCE) for throwaway users and
asserts on what Keycloak returns after the password step.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import os
import re
import secrets
import struct
import time
from urllib.parse import parse_qs, urljoin, urlparse

import httpx
import pytest

KC = os.getenv("KC_TEST_URL", "http://localhost:8180")
REALM = "lokoon"
CLIENT_ID = "lokoon-account-portal"
REDIRECT_URI = "http://localhost:3101/auth/callback"
ADMIN_USER = os.getenv("KC_BOOTSTRAP_ADMIN_USERNAME", "kc-bootstrap-admin")
ADMIN_PASS = os.getenv("KC_BOOTSTRAP_ADMIN_PASSWORD", "DevAdminChangeMe!2026")
PASSWORD = "Mfa-Test-Pw!" + secrets.token_hex(6)

MFA_ROLES = ["super_admin", "platform_admin", "security_admin", "iam_admin", "support_admin", "auditor"]
TOTP_SECRET = re.compile(r'name="totpSecret"[^>]*value="([^"]+)"')


def _form_action(page: str, form_id: str) -> str | None:
    """Action URL of the <form id=form_id>, independent of attribute order."""
    for tag in re.findall(r"<form[^>]*>", page):
        if f'id="{form_id}"' in tag:
            action = re.search(r'action="([^"]+)"', tag)
            return html.unescape(action.group(1)) if action else None
    return None


class Browser:
    """Keeps Keycloak's cookies like a browser on http://localhost would.

    Keycloak marks session cookies Secure; browsers still send them to localhost, httpx does not.
    """

    def __init__(self) -> None:
        self.client = httpx.AsyncClient(timeout=15, follow_redirects=False)
        self.cookies: dict[str, str] = {}

    async def go(self, method: str, url: str, **kw: object) -> httpx.Response:
        cookie = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        resp = await self.client.request(method, url, headers={"Cookie": cookie}, **kw)
        self.cookies.update({c.name: c.value for c in self.client.cookies.jar})
        self.client.cookies.clear()
        return resp

    async def aclose(self) -> None:
        await self.client.aclose()


def _totp(secret: str, step_offset: int = 0) -> str:
    """RFC 6238 TOTP matching the realm policy (HmacSHA1, 6 digits, 30s). Keycloak keys on the raw secret."""
    counter = int(time.time()) // 30 + step_offset
    digest = hmac.new(secret.encode(), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


async def _admin_headers(client: httpx.AsyncClient) -> dict[str, str]:
    resp = await client.post(
        f"{KC}/realms/master/protocol/openid-connect/token",
        data={"grant_type": "password", "client_id": "admin-cli",
              "username": ADMIN_USER, "password": ADMIN_PASS},
    )
    resp.raise_for_status()
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


async def _create_user(client: httpx.AsyncClient, headers: dict[str, str], role: str) -> tuple[str, str]:
    username = f"mfa-test-{role.replace('_', '-')}-{secrets.token_hex(4)}"
    resp = await client.post(
        f"{KC}/admin/realms/{REALM}/users", headers=headers,
        json={"username": username, "email": f"{username}@example.test", "emailVerified": True,
              "enabled": True, "firstName": "Mfa", "lastName": "Test", "requiredActions": [],
              "credentials": [{"type": "password", "value": PASSWORD, "temporary": False}]},
    )
    assert resp.status_code == 201, resp.text
    user_id = resp.headers["Location"].rsplit("/", 1)[-1]
    role_rep = (await client.get(f"{KC}/admin/realms/{REALM}/roles/{role}", headers=headers)).json()
    resp = await client.post(
        f"{KC}/admin/realms/{REALM}/users/{user_id}/role-mappings/realm", headers=headers, json=[role_rep]
    )
    assert resp.status_code == 204, resp.text
    return user_id, username


async def _password_login(browser: Browser, username: str) -> httpx.Response:
    """Run the browser flow up to and including the password step; return Keycloak's answer."""
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(secrets.token_urlsafe(48).encode()).digest()
    ).rstrip(b"=").decode()
    page = await browser.go(
        "GET", f"{KC}/realms/{REALM}/protocol/openid-connect/auth",
        params={"client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI, "response_type": "code",
                "scope": "openid", "state": secrets.token_hex(8),
                "code_challenge": challenge, "code_challenge_method": "S256"},
    )
    assert page.status_code == 200, page.text[:300]
    action = _form_action(page.text, "kc-form-login")
    assert action, "login form not found"
    return await browser.go("POST", action,
                            data={"username": username, "password": PASSWORD})


def _issued_code(resp: httpx.Response) -> bool:
    loc = resp.headers.get("location", "")
    return (resp.status_code in (302, 303) and loc.startswith(REDIRECT_URI)
            and "code" in parse_qs(urlparse(loc).query))


def _forced_totp_enrollment(resp: httpx.Response) -> bool:
    loc = resp.headers.get("location", "")
    return (resp.status_code in (302, 303) and "/login-actions/required-action" in loc
            and "execution=CONFIGURE_TOTP" in loc)


@pytest.mark.parametrize("role", MFA_ROLES)
async def test_admin_without_mfa_is_forced_to_enroll(role: str) -> None:
    async with httpx.AsyncClient(timeout=15) as client:
        headers = await _admin_headers(client)
        user_id, username = await _create_user(client, headers, role)
        browser = Browser()
        try:
            resp = await _password_login(browser, username)
            assert not _issued_code(resp), f"{role}: login completed with password only"
            assert _forced_totp_enrollment(resp), f"{role}: {resp.status_code} {resp.headers.get('location')}"
        finally:
            await browser.aclose()
            await client.delete(f"{KC}/admin/realms/{REALM}/users/{user_id}", headers=headers)


async def test_admin_with_totp_is_challenged_exactly_once() -> None:
    """Enroll TOTP through the real setup page, then log in again: one OTP prompt, then a code."""
    async with httpx.AsyncClient(timeout=15) as client:
        headers = await _admin_headers(client)
        user_id, username = await _create_user(client, headers, "security_admin")
        browser = Browser()
        try:
            # First login: forced enrollment.
            resp = await _password_login(browser, username)
            assert _forced_totp_enrollment(resp)
            setup = await browser.go("GET", urljoin(KC, resp.headers["location"]))
            secret = TOTP_SECRET.search(setup.text)
            action = _form_action(setup.text, "kc-totp-settings-form")
            assert secret and action, "TOTP setup page not rendered"
            totp_secret = html.unescape(secret.group(1))
            done = await browser.go("POST", action,
                                    data={"totp": _totp(totp_secret), "totpSecret": totp_secret,
                                          "userLabel": "test"})
            assert _issued_code(done), f"enrollment did not finish: {done.status_code}"

            # Second login (fresh browser): password -> OTP challenge -> code, no second prompt.
            await browser.aclose()
            browser = Browser()
            resp = await _password_login(browser, username)
            otp_action = _form_action(resp.text, "kc-otp-login-form")
            assert resp.status_code == 200 and otp_action, "no OTP challenge for enrolled admin"
            # Next time-step code: the enrollment code cannot be reused (otpPolicyCodeReusable=false).
            done = await browser.go("POST", otp_action,
                                    data={"otp": _totp(totp_secret, step_offset=1)})
            assert _issued_code(done), (
                f"expected code after one OTP, got {done.status_code} "
                f"(second OTP prompt: {_form_action(done.text, 'kc-otp-login-form') is not None})"
            )
        finally:
            await browser.aclose()
            await client.delete(f"{KC}/admin/realms/{REALM}/users/{user_id}", headers=headers)


async def test_plain_user_logs_in_without_mfa() -> None:
    """Control: proves the harness can complete a login, so the MFA assertions are meaningful."""
    async with httpx.AsyncClient(timeout=15) as client:
        headers = await _admin_headers(client)
        user_id, username = await _create_user(client, headers, "user")
        browser = Browser()
        try:
            resp = await _password_login(browser, username)
            assert _issued_code(resp), f"plain user did not get a code: {resp.status_code} {resp.text[:300]}"
        finally:
            await browser.aclose()
            await client.delete(f"{KC}/admin/realms/{REALM}/users/{user_id}", headers=headers)
