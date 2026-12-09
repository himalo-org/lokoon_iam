"""Live check: privileged realm roles cannot finish signing in without MFA.

Signs in throwaway users the way every app does, from its own form (the password grant; there is
no redirect sign-in), and asserts on what auth-service answers after the password.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import struct
import time

import httpx
import pytest

IDP = os.getenv("AUTH_TEST_URL", "http://localhost:8005")
REALM = "lokoon"
CLIENT_ID = "lokoon-account-portal"
TOKEN = f"{IDP}/realms/{REALM}/protocol/openid-connect/token"
PLATFORM_SECRET = os.getenv("AUTH_PLATFORM_ADMIN_SECRET", "dev_platform_admin_secret_change_me")
PASSWORD = "Mfa-Test-Pw!" + secrets.token_hex(6)

MFA_ROLES = ["super_admin", "platform_admin", "security_admin", "iam_admin", "support_admin", "auditor"]


def _totp(secret: str, step_offset: int = 0) -> str:
    """RFC 6238 TOTP matching the realm policy (HmacSHA1, 6 digits, 30s). keyed on the raw secret, like auth-service."""
    counter = int(time.time()) // 30 + step_offset
    digest = hmac.new(secret.encode(), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


async def _admin_headers(client: httpx.AsyncClient) -> dict[str, str]:
    resp = await client.post(
        f"{IDP}/realms/master/protocol/openid-connect/token",
        data={"grant_type": "client_credentials"},
        auth=("lokoon-platform-admin", PLATFORM_SECRET),
    )
    resp.raise_for_status()
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


async def _create_user(client: httpx.AsyncClient, headers: dict[str, str], role: str) -> tuple[str, str]:
    username = f"mfa-test-{role.replace('_', '-')}-{secrets.token_hex(4)}"
    resp = await client.post(
        f"{IDP}/admin/realms/{REALM}/users", headers=headers,
        json={"username": username, "email": f"{username}@example.test", "emailVerified": True,
              "enabled": True, "firstName": "Mfa", "lastName": "Test", "requiredActions": [],
              "credentials": [{"type": "password", "value": PASSWORD, "temporary": False}]},
    )
    assert resp.status_code == 201, resp.text
    user_id = resp.headers["Location"].rsplit("/", 1)[-1]
    role_rep = (await client.get(f"{IDP}/admin/realms/{REALM}/roles/{role}", headers=headers)).json()
    resp = await client.post(
        f"{IDP}/admin/realms/{REALM}/users/{user_id}/role-mappings/realm", headers=headers, json=[role_rep]
    )
    assert resp.status_code == 204, resp.text
    return user_id, username


async def _sign_in(client: httpx.AsyncClient, username: str, **extra: str) -> httpx.Response:
    return await client.post(TOKEN, data={"grant_type": "password", "client_id": CLIENT_ID, "scope": "openid",
                                          "username": username, "password": PASSWORD, **extra})


def _forced_totp_enrollment(resp: httpx.Response) -> bool:
    body = resp.json()
    return (resp.status_code == 400 and body.get("error") == "action_required"
            and "CONFIGURE_TOTP" in body.get("required_actions", []) and bool(body.get("totp_secret")))


@pytest.mark.parametrize("role", MFA_ROLES)
async def test_admin_without_mfa_is_forced_to_enroll(role: str) -> None:
    async with httpx.AsyncClient(timeout=15) as client:
        headers = await _admin_headers(client)
        user_id, username = await _create_user(client, headers, role)
        try:
            resp = await _sign_in(client, username)
            assert "access_token" not in resp.json(), f"{role}: signed in with password only"
            assert _forced_totp_enrollment(resp), f"{role}: {resp.status_code} {resp.text[:300]}"
        finally:
            await client.delete(f"{IDP}/admin/realms/{REALM}/users/{user_id}", headers=headers)


async def test_admin_with_totp_is_challenged_exactly_once() -> None:
    """Enroll TOTP from the app's form, then sign in again: one code, then tokens."""
    async with httpx.AsyncClient(timeout=15) as client:
        headers = await _admin_headers(client)
        user_id, username = await _create_user(client, headers, "security_admin")
        try:
            resp = await _sign_in(client, username)
            assert _forced_totp_enrollment(resp)
            secret = resp.json()["totp_secret"]
            done = await _sign_in(client, username, totp_secret=secret, otp=_totp(secret))
            assert done.status_code == 200 and "access_token" in done.json(), done.text[:300]

            resp = await _sign_in(client, username)
            assert resp.status_code == 400 and resp.json()["error"] == "mfa_required", resp.text[:300]
            # Next time-step code: the enrollment code cannot be reused.
            done = await _sign_in(client, username, otp=_totp(secret, step_offset=1))
            assert done.status_code == 200 and "access_token" in done.json(), done.text[:300]
        finally:
            await client.delete(f"{IDP}/admin/realms/{REALM}/users/{user_id}", headers=headers)


async def test_plain_user_logs_in_without_mfa() -> None:
    """Control: proves the harness can complete a sign-in, so the MFA assertions are meaningful."""
    async with httpx.AsyncClient(timeout=15) as client:
        headers = await _admin_headers(client)
        user_id, username = await _create_user(client, headers, "user")
        try:
            resp = await _sign_in(client, username)
            assert resp.status_code == 200 and "access_token" in resp.json(), resp.text[:300]
        finally:
            await client.delete(f"{IDP}/admin/realms/{REALM}/users/{user_id}", headers=headers)
