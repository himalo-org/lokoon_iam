"""MFA (TOTP, recovery codes, step-up, mandatory admin enrollment) and the email flows."""

from __future__ import annotations

import html
import re

import httpx
import jwt
import pytest

from conftest import (
    BASE, ISSUER, PASSWORD, PORTAL_CB, admin_token, create_user, exchange, follow_mail_link, form_action,
    link, login, mail_link, pkce, query, start_auth, totp, unique_email,
)

MFA_ROLES = ["super_admin", "platform_admin", "security_admin", "iam_admin", "support_admin", "auditor"]
TOTP_SECRET = re.compile(r'name="totpSecret" value="([^"]+)"')


def claims_of(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


def issued_code(resp: httpx.Response) -> bool:
    loc = resp.headers.get("location", "")
    return resp.status_code in (302, 303) and loc.startswith(PORTAL_CB) and "code=" in loc


async def enroll_totp(c: httpx.AsyncClient, resp: httpx.Response) -> tuple[str, httpx.Response]:
    """Follow the forced CONFIGURE_TOTP redirect and complete the setup page."""
    assert resp.status_code == 302 and "execution=CONFIGURE_TOTP" in resp.headers["location"], resp.text[:300]
    setup = await c.get(resp.headers["location"])
    secret = html.unescape(TOTP_SECRET.search(setup.text).group(1))
    done = await c.post(form_action(setup.text, "kc-totp-settings-form"),
                        data={"totp": totp(secret), "totpSecret": secret, "userLabel": "phone"})
    return secret, done


@pytest.mark.parametrize("role", MFA_ROLES)
async def test_admin_roles_must_enroll_before_any_code(client, role):
    headers = await admin_token(client)
    _, username = await create_user(client, headers, roles=(role,))
    resp = await login(client, username, PASSWORD, challenge=pkce()[1])
    assert not issued_code(resp), f"{role}: password alone completed the login"
    assert "execution=CONFIGURE_TOTP" in resp.headers["location"]


async def test_totp_enrollment_then_exactly_one_challenge(client):
    headers = await admin_token(client)
    _, username = await create_user(client, headers, roles=("security_admin",))
    verifier, challenge = pkce()
    secret, done = await enroll_totp(client, await login(client, username, PASSWORD, challenge=challenge))
    assert issued_code(done)
    tokens = (await exchange(client, query(done.headers["location"])["code"], verifier)).json()
    claims = claims_of(tokens["access_token"])
    assert set(claims["amr"]) == {"pwd", "otp"} and claims["acr"] == "2" and "mfa_at" in claims

    async with httpx.AsyncClient(base_url=BASE, timeout=30) as fresh:
        resp = await login(fresh, username, PASSWORD, challenge=pkce()[1])
        action = form_action(resp.text, "kc-otp-login-form")
        assert resp.status_code == 200 and action
        # The enrollment code can't be replayed; a wrong code is rejected.
        assert (await fresh.post(action, data={"otp": totp(secret)})).status_code == 401
        wrong = "000000" if totp(secret, 1) != "000000" else "111111"
        assert (await fresh.post(action, data={"otp": wrong})).status_code == 401
        done = await fresh.post(action, data={"otp": totp(secret, 1)})
        assert issued_code(done), "expected a code after one OTP"


async def test_recovery_codes_work_once(client):
    headers = await admin_token(client)
    _, username = await create_user(client, headers)
    # A plain user adds TOTP from the account console, which hands out recovery codes.
    resp = await login(client, username, PASSWORD, challenge=pkce()[1])
    assert issued_code(resp)
    setup = await client.get(f"{ISSUER}/account/console/totp")
    secret = html.unescape(TOTP_SECRET.search(setup.text).group(1))
    csrf = re.search(r'name="csrf" value="([^"]+)"', setup.text).group(1)
    codes_page = await client.post(f"{ISSUER}/account/console/totp",
                                   data={"totp": totp(secret), "totpSecret": secret, "csrf": csrf})
    codes = re.findall(r"<li>([A-Z0-9]{5}-[A-Z0-9]{5})</li>", codes_page.text)
    assert len(codes) == 10

    for attempt, expect in ((codes[0], True), (codes[0], False)):
        async with httpx.AsyncClient(base_url=BASE, timeout=30) as fresh:
            page = await login(fresh, username, PASSWORD, challenge=pkce()[1])
            done = await fresh.post(form_action(page.text, "kc-recovery-code-login-form"),
                                    data={"recoveryCode": attempt.lower()})
            assert issued_code(done) is expect


async def test_step_up_asks_only_for_the_second_factor(client):
    headers = await admin_token(client)
    _, username = await create_user(client, headers, roles=("iam_admin",))
    _, done = await enroll_totp(client, await login(client, username, PASSWORD, challenge=pkce()[1]))
    assert issued_code(done)
    # Existing MFA session: acr=mfa is satisfied silently.
    again = await start_auth(client, challenge=pkce()[1], acr_values="urn:keycloak:acr:mfa")
    assert issued_code(again)

    _, plain = await create_user(client, headers)
    async with httpx.AsyncClient(base_url=BASE, timeout=30) as c2:
        assert issued_code(await login(c2, plain, PASSWORD, challenge=pkce()[1]))
        # Password-only session + step-up request: enroll a factor, no password prompt.
        step = await start_auth(c2, challenge=pkce()[1], acr_values="urn:keycloak:acr:mfa")
        assert step.status_code == 302 and "execution=CONFIGURE_TOTP" in step.headers["location"]


async def test_admin_execute_actions_email(client):
    headers = await admin_token(client)
    user_id, username = await create_user(client, headers)
    r = await client.put(f"{BASE}/admin/realms/lokoon/users/{user_id}/execute-actions-email",
                         headers=headers, json=["UPDATE_PASSWORD"])
    assert r.status_code == 204, r.text
    async with httpx.AsyncClient(base_url=BASE, timeout=30) as browser:
        page = await follow_mail_link(browser, await mail_link(f"{username}@example.com", "Update your account"))
        assert page.status_code == 302 and "execution=UPDATE_PASSWORD" in page.headers["location"]
        form = await browser.get(page.headers["location"])
        new = "Brand-New-Passw0rd!"
        same = await browser.post(form_action(form.text, "kc-passwd-update-form"),
                                  data={"password-new": PASSWORD, "password-confirm": PASSWORD})
        assert same.status_code == 400 and "used this password recently" in html.unescape(same.text)
        done = await browser.post(form_action(form.text, "kc-passwd-update-form"),
                                  data={"password-new": new, "password-confirm": new})
        assert done.status_code == 200 and "account has been updated" in done.text
    assert issued_code(await login(client, username, new, challenge=pkce()[1]))


async def test_forgot_password_link_is_single_use(client):
    headers = await admin_token(client)
    _, username = await create_user(client, headers)
    email = f"{username}@example.com"
    page = await start_auth(client, challenge=pkce()[1])
    forgot = await client.get(link(page.text, "login-actions/reset-credentials"))
    sent = await client.post(form_action(forgot.text, "kc-reset-password-form"), data={"username": email})
    assert "If an account exists" in sent.text
    # Unknown accounts get the same answer.
    other = await client.post(form_action(forgot.text, "kc-reset-password-form"),
                              data={"username": unique_email()})
    assert "If an account exists" in other.text

    url = await mail_link(email, "Reset password")
    assert (await client.get(url)).status_code == 200
    new = "Reset-Passw0rd-123!"
    done = await client.post(url, data={"password-new": new, "password-confirm": new})
    assert done.status_code == 200 and "password has been updated" in done.text
    again = "Reset-Passw0rd-456!"
    assert (await client.post(url, data={"password-new": again, "password-confirm": again})).status_code == 400
    async with httpx.AsyncClient(base_url=BASE, timeout=30) as fresh:
        assert (await login(fresh, username, PASSWORD, challenge=pkce()[1])).status_code == 401
        assert issued_code(await login(fresh, username, new, challenge=pkce()[1]))


async def test_magic_link_sign_in(client):
    headers = await admin_token(client)
    _, username = await create_user(client, headers)
    verifier, challenge = pkce()
    page = await start_auth(client, challenge=challenge)
    form = await client.get(link(page.text, "login-actions/magic-link"))
    await client.post(form_action(form.text, "kc-magic-link-form"), data={"username": username})
    url = await mail_link(f"{username}@example.com", "Your sign-in link")
    done = await follow_mail_link(client, url)
    assert issued_code(done)
    tokens = (await exchange(client, query(done.headers["location"])["code"], verifier)).json()
    assert claims_of(tokens["access_token"])["amr"] == ["email"]
    async with httpx.AsyncClient(base_url=BASE, timeout=30) as other:
        reused = await other.post(url, data={"confirm": "1"})
        assert reused.status_code == 400 and "invalid or has expired" in reused.text


async def test_unverified_registration_cannot_finish(client):
    email = unique_email()
    page = await start_auth(client, challenge=pkce()[1])
    reg = await client.get(link(page.text, "login-actions/registration"))
    resp = await client.post(form_action(reg.text, "kc-register-form"), data={
        "email": email, "password": PASSWORD, "password-confirm": PASSWORD})
    assert resp.status_code == 302 and "execution=VERIFY_EMAIL" in resp.headers["location"]
    waiting = await client.get(resp.headers["location"])
    still = await client.post(form_action(waiting.text, "kc-verify-email-form"), data={"continue": "yes"})
    assert still.status_code == 200 and "isn't verified yet" in html.unescape(still.text)
    assert await mail_link(email, "Verify email")
