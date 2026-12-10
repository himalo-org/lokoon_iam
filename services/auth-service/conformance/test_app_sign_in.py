"""Apps' own sign-in forms: grant_type=password, with lockout, MFA and required actions."""

from __future__ import annotations

import asyncio
import time

import httpx
from conftest import (
    APP,
    APP_ORIGIN,
    BASE,
    MAX_FAILURES,
    PASSWORD,
    PORTAL,
    admin_token,
    create_user,
    follow_mail_link,
    mail_link,
    password_grant,
    refresh,
    totp,
    unique_email,
)
from test_mfa_email import claims_of


async def test_password_sign_in_issues_a_session(client):
    _, username = await create_user(client, await admin_token(client))
    resp = await password_grant(client, username)
    assert resp.status_code == 200, resp.text
    tokens = resp.json()
    assert {"access_token", "refresh_token", "id_token"} <= tokens.keys()
    assert claims_of(tokens["access_token"])["amr"] == ["pwd"]
    assert "access_token" in await refresh(client, tokens["refresh_token"], PORTAL)


async def test_wrong_password_is_generic_and_locks_out(client):
    _, username = await create_user(client, await admin_token(client))
    unknown = await password_grant(client, "no-such-user")
    assert unknown.json() == {"error": "invalid_grant", "error_description": "Invalid user credentials"}
    for _ in range(MAX_FAILURES):
        assert (await password_grant(client, username, "wrong")).json() == unknown.json()
    # Locked: even the right password fails, with the same answer.
    assert (await password_grant(client, username)).json() == unknown.json()


async def test_admin_enrolls_an_authenticator_without_any_page(client):
    _, username = await create_user(client, await admin_token(client), roles=("security_admin",))
    pending = (await password_grant(client, username)).json()
    assert pending["error"] == "action_required" and pending["required_actions"] == ["CONFIGURE_TOTP"]
    assert pending["totp_uri"].startswith("otpauth://totp/") and pending["totp_secret"]
    secret = pending["totp_secret"]
    wrong = "000000" if totp(secret) != "000000" else "111111"
    bad = (await password_grant(client, username, totp_secret=secret, otp=wrong)).json()
    assert bad["error"] == "invalid_grant"
    enrolled = await password_grant(client, username, totp_secret=secret, otp=totp(secret))
    assert enrolled.status_code == 200, enrolled.text
    assert set(claims_of(enrolled.json()["access_token"])["amr"]) == {"pwd", "otp"}

    # From now on: password alone is not enough; the enrollment code can't be replayed.
    assert (await password_grant(client, username)).json()["error"] == "mfa_required"
    assert (await password_grant(client, username, otp=totp(secret))).json()["error"] == "invalid_grant"
    ok = await password_grant(client, username, otp=totp(secret, 1))
    assert ok.status_code == 200, ok.text


async def test_temporary_password_is_changed_in_the_app(client):
    headers = await admin_token(client)
    user_id, username = await create_user(client, headers)
    r = await client.put(f"{BASE}/admin/realms/lokoon/users/{user_id}/reset-password", headers=headers,
                         json={"type": "password", "value": "Temporary-Horse-7-Lamp", "temporary": True})
    assert r.status_code == 204, r.text
    temp = "Temporary-Horse-7-Lamp"
    pending = (await password_grant(client, username, temp)).json()
    assert pending["required_actions"] == ["UPDATE_PASSWORD"]
    weak = (await password_grant(client, username, temp, new_password="short")).json()
    assert weak["error"] == "password_rejected"
    new = "Brand-New-Horse-42-Staple"
    assert (await password_grant(client, username, temp, new_password=new)).status_code == 200
    assert (await password_grant(client, username, temp)).json()["error"] == "invalid_grant"
    assert (await password_grant(client, username, new)).status_code == 200


async def test_service_clients_cannot_use_it(client):
    _, username = await create_user(client, await admin_token(client))
    resp = await password_grant(client, username, client_id="lokoon-platform-admin")
    assert resp.json()["error"] in ("unauthorized_client", "invalid_client")


async def account(c: httpx.AsyncClient, token: str, path: str, body: dict) -> httpx.Response:
    return await c.post(f"{BASE}/realms/lokoon/account/{path}", json=body,
                        headers={"Authorization": f"Bearer {token}"})


async def test_sign_in_methods_are_managed_from_the_app(client):
    _, username = await create_user(client, await admin_token(client))
    token = (await password_grant(client, username)).json()["access_token"]

    # Every change needs the current password, not just the access token.
    assert (await account(client, token, "totp", {"current_password": "nope"})).status_code == 403
    setup = (await account(client, token, "totp", {"current_password": PASSWORD})).json()
    assert setup["uri"].startswith("otpauth://totp/")
    bad = await account(client, token, "totp", {"current_password": PASSWORD, "secret": setup["secret"], "code": "x"})
    assert bad.status_code == 400
    done = await account(client, token, "totp", {"current_password": PASSWORD, "secret": setup["secret"],
                                                 "code": totp(setup["secret"])})
    assert done.status_code == 200 and len(done.json()["recovery_codes"]) >= 8
    code = done.json()["recovery_codes"][0]

    # The new factor now guards sign-in; a recovery code works once.
    assert (await password_grant(client, username)).json()["error"] == "mfa_required"
    assert (await password_grant(client, username, recovery_code=code)).status_code == 200
    assert (await password_grant(client, username, recovery_code=code)).json()["error"] == "invalid_grant"

    # Password change: policy enforced, other sessions ended, the old password stops working.
    other = (await password_grant(client, username, otp=totp(setup["secret"], 1))).json()
    weak = await account(client, token, "password", {"current_password": PASSWORD, "new_password": "short"})
    assert weak.json()["error"] == "password_rejected"
    new = "Another-Fresh-Horse-88"
    r = await account(client, token, "password", {"current_password": PASSWORD, "new_password": new})
    assert r.status_code == 204, r.text
    assert (await refresh(client, other["refresh_token"], PORTAL)).get("error") == "invalid_grant"
    assert (await password_grant(client, username, otp=totp(setup["secret"], 1))).json()["error"] == "invalid_grant"


async def test_account_api_rejects_other_clients_tokens(client):
    headers = await admin_token(client)
    r = await account(client, headers["Authorization"].split()[1], "password",
                      {"current_password": PASSWORD, "new_password": "x"})
    assert r.status_code == 401


async def test_admin_with_temporary_password_finishes_every_step_in_the_app(client):
    headers = await admin_token(client)
    user_id, username = await create_user(client, headers, roles=("security_admin",))
    temp = "Temporary-Admin-5-Kettle"
    r = await client.put(f"{BASE}/admin/realms/lokoon/users/{user_id}/reset-password", headers=headers,
                         json={"type": "password", "value": temp, "temporary": True})
    assert r.status_code == 204, r.text
    new = "Settled-Admin-9-Teapot"
    first = (await password_grant(client, username, temp)).json()
    assert first["required_actions"] == ["UPDATE_PASSWORD"]
    second = (await password_grant(client, username, temp, new_password=new)).json()
    assert second["required_actions"] == ["CONFIGURE_TOTP"]
    # Nothing is applied until every step is done.
    assert (await password_grant(client, username, temp)).json()["required_actions"] == ["UPDATE_PASSWORD"]
    secret = second["totp_secret"]
    done = await password_grant(client, username, temp, new_password=new, totp_secret=secret, otp=totp(secret))
    assert done.status_code == 200, done.text
    assert (await password_grant(client, username, new, otp=totp(secret, 1))).status_code == 200


async def test_password_sign_in_gets_the_interactive_budget(client):
    from test_hardening import INTERACTIVE_LIMIT
    _, username = await create_user(client, await admin_token(client))
    # The limiter counts per clock minute: don't let the burst straddle a minute boundary.
    if time.time() % 60 > 45:
        await asyncio.sleep(61 - time.time() % 60)
    tokens = (await password_grant(client, username)).json()
    statuses = [(await password_grant(client, "nobody", "x")).status_code for _ in range(INTERACTIVE_LIMIT + 1)]
    assert statuses[-1] == 429, "password guessing must not get the token endpoint's large budget"
    # Counted per account: everyone else signing in from this IP isn't blocked.
    assert (await password_grant(client, username)).status_code == 200
    # Token refreshes from the same IP keep their own budget.
    assert "access_token" in await refresh(client, tokens["refresh_token"], PORTAL)


async def test_forgot_password_from_the_app(client):
    _, username = await create_user(client, await admin_token(client))
    url = f"{BASE}/realms/lokoon/login-actions/forgot-password"
    unknown = await client.post(url, json={"username": "nobody-" + username})
    known = await client.post(url, json={"username": username})
    assert unknown.status_code == known.status_code == 202 and unknown.content == known.content
    # Apps call it from the browser: CORS for registered origins only.
    pre = await client.options(url, headers={"Origin": APP_ORIGIN, "Access-Control-Request-Method": "POST"})
    assert pre.headers.get("access-control-allow-origin") == APP_ORIGIN
    evil = await client.options(url, headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
    assert "access-control-allow-origin" not in evil.headers

    link = await mail_link(f"{username}@example.com", "Reset your password")
    new = "Forgot-Then-Reset-77"
    done = await client.post(link, data={"password-new": new, "password-confirm": new})
    assert done.status_code == 200 and "password has been updated" in done.text
    assert (await password_grant(client, username, new)).status_code == 200
    assert (await password_grant(client, username)).json()["error"] == "invalid_grant"


async def test_apps_are_registered_without_redirects(client):
    """Products are registered by a developer with an admin account; no client has redirect URLs."""
    h = await admin_token(client)
    reps = (await client.get(f"{BASE}/admin/realms/lokoon/clients", headers=h)).json()
    assert reps and all("redirectUris" not in r for r in reps)
    assert APP in {r["clientId"] for r in reps}
    for asked in ({"redirectUris": ["https://app.example/cb"]},
                  {"attributes": {"post.logout.redirect.uris": "https://app.example/*"}},
                  {"webOrigins": ["https://app.example/cb"]}):
        r = await client.post(f"{BASE}/admin/realms/lokoon/clients", headers=h,
                              json={"clientId": "redirecting-app", "publicClient": True, **asked})
        assert r.status_code == 400, asked
    # A registered app's users sign in from its own form.
    _, username = await create_user(client, h)
    assert (await password_grant(client, username, client_id=APP)).status_code == 200


async def test_sign_up_from_the_app(client):
    url = f"{BASE}/realms/lokoon/login-actions/register"
    email = unique_email()
    weak = await client.post(url, json={"email": email, "password": "short"})
    assert weak.status_code == 400 and weak.json()["error"] == "invalid_registration"
    made = await client.post(url, json={"email": email, "password": PASSWORD, "firstName": "Ada"})
    assert made.status_code == 201 and made.json() == {"verify_email": True}, made.text
    again = await client.post(url, json={"email": email, "password": PASSWORD})
    assert again.status_code == 409 and again.json()["error"] == "account_exists"

    # Until the mailed link is opened, signing in asks for it; afterwards it works.
    pending = (await password_grant(client, email)).json()
    assert pending["error"] == "action_required" and pending["required_actions"] == ["VERIFY_EMAIL"]
    await follow_mail_link(client, await mail_link(email, "Verify your email"))
    ok = await password_grant(client, email)
    assert ok.status_code == 200, ok.text
    assert claims_of(ok.json()["id_token"])["given_name"] == "Ada"

    h = await admin_token(client)
    assert (await client.put(f"{BASE}/admin/realms/lokoon", headers=h, json={"registrationAllowed": False})).status_code == 204
    try:
        off = await client.post(url, json={"email": unique_email(), "password": PASSWORD})
        assert off.status_code == 403 and off.json()["error"] == "registration_disabled"
    finally:
        await client.put(f"{BASE}/admin/realms/lokoon", headers=h, json={"registrationAllowed": True})
