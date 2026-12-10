"""MFA (mandatory admin enrollment, step-up) and the email links, all from an app's own form."""

from __future__ import annotations

import html

import httpx
import jwt
import pytest

from conftest import (
    APP, BASE, PASSWORD, admin_token, create_user, follow_mail_link, mail_link, password_grant, totp, unique_email,
)

MFA_ROLES = ["super_admin", "platform_admin", "security_admin", "iam_admin", "support_admin", "auditor"]


def claims_of(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


@pytest.mark.parametrize("role", MFA_ROLES)
async def test_admin_roles_must_enroll_before_any_token(client, role):
    _, username = await create_user(client, await admin_token(client), roles=(role,))
    resp = (await password_grant(client, username, client_id=APP)).json()
    assert "access_token" not in resp, f"{role}: password alone signed in"
    assert resp["required_actions"] == ["CONFIGURE_TOTP"]


async def test_mfa_tokens_carry_acr_and_mfa_time(client):
    _, username = await create_user(client, await admin_token(client), roles=("security_admin",))
    secret = (await password_grant(client, username, client_id=APP)).json()["totp_secret"]
    done = await password_grant(client, username, client_id=APP, totp_secret=secret, otp=totp(secret))
    claims = claims_of(done.json()["access_token"])
    assert set(claims["amr"]) == {"pwd", "otp"} and claims["acr"] == "2" and "mfa_at" in claims


async def test_step_up_asks_for_a_second_factor(client):
    _, plain = await create_user(client, await admin_token(client))
    assert (await password_grant(client, plain, client_id=APP)).status_code == 200
    # The app asks for MFA (acr_values): a user without a factor sets one up first.
    step = (await password_grant(client, plain, client_id=APP, acr_values="mfa")).json()
    assert step["required_actions"] == ["CONFIGURE_TOTP"]


async def test_admin_execute_actions_email(client):
    headers = await admin_token(client)
    user_id, username = await create_user(client, headers)
    url = f"{BASE}/admin/realms/lokoon/users/{user_id}/execute-actions-email"
    redirect = await client.put(url, headers=headers, params={"redirect_uri": "https://app.example/"},
                                json=["UPDATE_PASSWORD"])
    assert redirect.status_code == 400
    r = await client.put(url, headers=headers, json=["UPDATE_PASSWORD", "CONFIGURE_TOTP"])
    assert r.status_code == 204, r.text
    link = await mail_link(f"{username}@example.com", "Update your account")
    async with httpx.AsyncClient(base_url=BASE, timeout=30) as browser:
        form = await browser.get(link)
        assert form.status_code == 200 and 'id="auth-passwd-update-form"' in form.text
        same = await browser.post(link, data={"password-new": PASSWORD, "password-confirm": PASSWORD})
        assert same.status_code == 400 and "used this password recently" in html.unescape(same.text)
        new = "Brand-New-Passw0rd!"
        done = await browser.post(link, data={"password-new": new, "password-confirm": new})
        assert done.status_code == 200 and "Sign in to the app to finish" in done.text
        assert (await browser.post(link, data={"password-new": new, "password-confirm": new})).status_code == 400
    # The authenticator app is set up at the next sign-in, in the app.
    pending = (await password_grant(client, username, new, client_id=APP)).json()
    assert pending["required_actions"] == ["CONFIGURE_TOTP"]


async def test_forgot_password_link_is_single_use(client):
    _, username = await create_user(client, await admin_token(client))
    url = f"{BASE}/realms/lokoon/login-actions/forgot-password"
    assert (await client.post(url, json={"username": f"{username}@example.com"})).status_code == 202
    link = await mail_link(f"{username}@example.com", "Reset your password")
    assert (await client.get(link)).status_code == 200
    new = "Reset-Passw0rd-123!"
    done = await client.post(link, data={"password-new": new, "password-confirm": new})
    assert done.status_code == 200 and "password has been updated" in done.text
    again = "Reset-Passw0rd-456!"
    assert (await client.post(link, data={"password-new": again, "password-confirm": again})).status_code == 400
    assert (await password_grant(client, username, client_id=APP)).json()["error"] == "invalid_grant"
    assert (await password_grant(client, username, new, client_id=APP)).status_code == 200


async def test_verify_email_link(client):
    email = unique_email()
    made = await client.post(f"{BASE}/realms/lokoon/login-actions/register", json={"email": email, "password": PASSWORD})
    assert made.status_code == 201
    link = await mail_link(email, "Verify your email")
    page = await client.get(link)  # link scanners only GET: nothing happens yet
    assert page.status_code == 200 and 'id="confirm-form"' in page.text
    assert (await password_grant(client, email, client_id=APP)).json()["required_actions"] == ["VERIFY_EMAIL"]
    done = await follow_mail_link(client, link)
    assert "has been verified" in done.text
    assert (await password_grant(client, email, client_id=APP)).status_code == 200
    assert (await client.post(link, data={"confirm": "1"})).status_code == 400  # single use
