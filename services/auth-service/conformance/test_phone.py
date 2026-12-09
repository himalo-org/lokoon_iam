"""Phone numbers: verify by SMS code from the app, then sign in with a texted code.

Needs the fake provider (sms_sink.py) and auth-service started with four providers in order:
`capped` (DAILY_LIMIT=1) -> `monthly` (MONTHLY_LIMIT=1) -> `broken` (always fails) -> `sink`,
SMS_SIGNUP_PER_HOUR=2, and SMS_SINK_URL pointing at it. Run against a fresh stack (the sign-up cap is per hour).
"""

from __future__ import annotations

import asyncio
import os
import re
import secrets

import httpx
import pytest
from conftest import BASE, PASSWORD, admin_token, create_user, totp
from conftest import password_grant
from test_app_sign_in import account
from test_mfa_email import claims_of

SINK = os.environ.get("SMS_SINK_URL", "")
pytestmark = pytest.mark.skipif(not SINK, reason="SMS_SINK_URL not set (fake SMS provider)")
CODE_URL = f"{BASE}/realms/lokoon/login-actions/phone-code"
OPTIONS_URL = f"{BASE}/realms/lokoon/login-actions/sign-in-options"


async def set_options(client, **options: bool) -> None:
    resp = await client.put(f"{BASE}/admin/realms/lokoon", headers=await admin_token(client), json=options)
    assert resp.status_code == 204, resp.text


@pytest.fixture(autouse=True)
async def phone_sign_in_only(client):
    """Each test starts with phone sign-in on, phone sign-up and the texted second factor off."""
    await set_options(client, phoneLoginAllowed=True, phoneRegistrationAllowed=False, smsSecondFactorAllowed=False)


def new_number() -> str:
    return "+1555" + "".join(secrets.choice("0123456789") for _ in range(7))


async def texts(to: str) -> list[dict]:
    async with httpx.AsyncClient() as c:
        return [m for m in (await c.get(f"{SINK}/messages")).json() if m["to"] == to]


async def last_code(to: str, count: int = 1) -> str:
    for _ in range(50):
        delivered = [m for m in await texts(to) if m["via"] != "fail"]
        if len(delivered) >= count:
            return re.match(r"\d{6}", delivered[-1]["text"]).group(0)
        await asyncio.sleep(0.2)
    raise AssertionError(f"no SMS to {to}")


async def signed_in_user(client) -> tuple[str, str]:
    _, username = await create_user(client, await admin_token(client))
    token = (await password_grant(client, username)).json()["access_token"]
    return username, token


async def add_phone(client, token: str, phone: str) -> None:
    sent = await account(client, token, "phone", {"phone": phone, "current_password": PASSWORD})
    assert sent.status_code == 200, sent.text
    verified = await account(client, token, "phone/verify", {"phone": phone, "code": await last_code(phone)})
    assert verified.status_code == 204, verified.text


async def test_phone_is_verified_from_the_app(client):
    _, token = await signed_in_user(client)
    phone = new_number()
    wrong = await account(client, token, "phone", {"phone": phone, "current_password": "nope"})
    assert wrong.status_code == 403
    bad = await account(client, token, "phone", {"phone": "98123", "current_password": PASSWORD})
    assert bad.status_code == 400 and bad.json()["error"] == "invalid_phone"

    assert (await account(client, token, "phone", {"phone": phone, "current_password": PASSWORD})).status_code == 200
    again = await account(client, token, "phone", {"phone": phone, "current_password": PASSWORD})
    assert again.status_code == 429  # one code a minute
    code = await last_code(phone)
    other = f"{(int(code) + 1) % 1_000_000:06}"
    assert (await account(client, token, "phone/verify", {"phone": phone, "code": other})).status_code == 400
    assert (await account(client, token, "phone/verify", {"phone": phone, "code": code})).status_code == 204
    me = (await client.get(f"{BASE}/realms/lokoon/account", headers={"Authorization": f"Bearer {token}"})).json()
    assert me["phoneNumber"] == phone and me["phoneVerified"] is True

    # Someone else can't take a verified number.
    _, token2 = await signed_in_user(client)
    await asyncio.sleep(61)  # the number's one-a-minute limit
    assert (await account(client, token2, "phone", {"phone": phone, "current_password": PASSWORD})).status_code == 200
    taken = await account(client, token2, "phone/verify", {"phone": phone, "code": await last_code(phone, 2)})
    assert taken.status_code == 409 and taken.json()["error"] == "phone_in_use"


async def test_sign_in_with_a_texted_code(client):
    username, token = await signed_in_user(client)
    phone = new_number()
    await add_phone(client, token, phone)
    await asyncio.sleep(61)

    unknown = await client.post(CODE_URL, json={"phone": new_number()})
    known = await client.post(CODE_URL, json={"phone": phone})
    assert unknown.status_code == known.status_code == 202 and unknown.content == known.content
    assert (await client.post(CODE_URL, json={"phone": "12345"})).status_code == 400
    code = await last_code(phone, 2)

    grant = {"phone": phone, "phone_code": f"{(int(code) + 1) % 1_000_000:06}", "username": "", "password": ""}
    assert (await password_grant(client, **grant)).json()["error"] == "invalid_grant"
    ok = await password_grant(client, **{**grant, "phone_code": code, "scope": "openid phone"})
    assert ok.status_code == 200, ok.text
    claims = claims_of(ok.json()["id_token"])
    assert claims["phone_number"] == phone and claims["phone_number_verified"] is True
    assert "sms" in claims_of(ok.json()["access_token"]).get("amr", ["sms"])
    # Single use.
    assert (await password_grant(client, **{**grant, "phone_code": code})).json()["error"] == "invalid_grant"
    # A code sent to the number is never accepted for another account's password sign-in.
    assert (await password_grant(client, username, code)).json()["error"] == "invalid_grant"


async def test_removed_number_no_longer_signs_in(client):
    _, token = await signed_in_user(client)
    phone = new_number()
    await add_phone(client, token, phone)
    assert (await client.request("DELETE", f"{BASE}/realms/lokoon/account/phone",
                                 headers={"Authorization": f"Bearer {token}"},
                                 json={"current_password": PASSWORD})).status_code == 204
    await asyncio.sleep(61)
    assert (await client.post(CODE_URL, json={"phone": phone})).status_code == 202
    await asyncio.sleep(1)
    assert len([m for m in await texts(phone) if m["via"] != "fail"]) == 1  # no sign-in code sent


async def test_providers_fall_back_and_free_quota_is_respected(client):
    # Every test above texted through the chain: `capped` took at most its 1 a day, then `broken`
    # failed each time and `sink` delivered.
    async with httpx.AsyncClient() as c:
        log = (await c.get(f"{SINK}/messages")).json()
    via = [m["via"] for m in log]
    assert via.count("capped") <= 1 and via.count("monthly") <= 1
    assert via.count("sink") >= 1 and via.count("fail") >= via.count("sink")
    for i, m in enumerate(log):
        if m["via"] == "sink":
            assert log[i - 1]["via"] == "fail" and log[i - 1]["to"] == m["to"]


async def test_texted_code_carries_through_a_second_factor(client):
    _, token = await signed_in_user(client)
    phone = new_number()
    await add_phone(client, token, phone)
    secret = (await account(client, token, "totp", {"current_password": PASSWORD})).json()["secret"]
    enrolled = await account(client, token, "totp", {"current_password": PASSWORD, "secret": secret, "code": totp(secret)})
    assert enrolled.status_code == 200, enrolled.text
    await asyncio.sleep(61)
    assert (await client.post(CODE_URL, json={"phone": phone})).status_code == 202
    grant = {"phone": phone, "phone_code": await last_code(phone, 2), "username": "", "password": ""}

    first = await password_grant(client, **grant)
    assert first.json()["error"] == "mfa_required"  # the texted code alone isn't enough here
    done = await password_grant(client, **grant, otp=totp(secret, 1))
    assert done.status_code == 200, done.text
    assert (await password_grant(client, **grant, otp=totp(secret, 2))).json()["error"] == "invalid_grant"


async def test_the_realm_chooses_what_phones_can_do(client):
    opts = (await client.get(OPTIONS_URL)).json()
    assert opts["phoneLogin"] is True and opts["phoneRegistration"] is False and opts["smsSecondFactor"] is False
    await set_options(client, phoneLoginAllowed=False)
    assert (await client.get(OPTIONS_URL)).json()["phoneLogin"] is False
    off = await client.post(CODE_URL, json={"phone": new_number()})
    assert off.status_code == 403 and off.json()["error"] == "phone_sign_in_disabled"
    grant = await password_grant(client, "", "", phone=new_number(), phone_code="123456")
    assert grant.status_code == 403 and grant.json()["error"] == "phone_sign_in_disabled"
    assert (await client.get(f"{BASE}/realms/nope/login-actions/sign-in-options")).status_code == 404


async def test_sign_up_with_only_a_phone_number(client):
    phone = new_number()
    assert (await client.post(CODE_URL, json={"phone": phone})).status_code == 202
    await asyncio.sleep(1)
    assert await texts(phone) == []  # sign-up is off: a new number gets nothing

    await set_options(client, phoneRegistrationAllowed=True)
    await asyncio.sleep(61)
    assert (await client.post(CODE_URL, json={"phone": phone})).status_code == 202
    code = await last_code(phone)
    grant = {"phone": phone, "phone_code": code, "scope": "openid phone profile"}
    wrong = await password_grant(client, "", "", **{**grant, "phone_code": f"{(int(code) + 1) % 1_000_000:06}"})
    assert wrong.json()["error"] == "invalid_grant"
    ok = await password_grant(client, "", "", **grant)
    assert ok.status_code == 200, ok.text
    claims = claims_of(ok.json()["id_token"])
    assert claims["phone_number"] == phone and claims["phone_number_verified"] is True
    assert claims["preferred_username"].startswith("user-") and phone[1:] not in claims["preferred_username"]
    assert (await password_grant(client, "", "", **grant)).json()["error"] == "invalid_grant"  # single use

    # The number now belongs to that account: the next code signs into it, no second account.
    await asyncio.sleep(61)
    assert (await client.post(CODE_URL, json={"phone": phone})).status_code == 202
    again = await password_grant(client, "", "", **{**grant, "phone_code": await last_code(phone, 2)})
    assert again.status_code == 200, again.text
    assert claims_of(again.json()["id_token"])["sub"] == claims["sub"]

    # No password: a fresh sign-in stands in for one, and the number can't go while it's the only way in.
    token = again.json()["access_token"]
    remove = await client.request("DELETE", f"{BASE}/realms/lokoon/account/phone",
                                  headers={"Authorization": f"Bearer {token}"}, json={})
    assert remove.status_code == 409 and remove.json()["error"] == "phone_needed"
    assert (await account(client, token, "password", {"new_password": PASSWORD})).status_code == 204


async def test_phone_sign_up_alone_also_lets_those_accounts_sign_in(client):
    await set_options(client, phoneLoginAllowed=False, phoneRegistrationAllowed=True)
    assert (await client.get(OPTIONS_URL)).json()["phoneLogin"] is True


async def test_texted_code_as_the_second_factor(client):
    username, token = await signed_in_user(client)
    phone = new_number()
    await add_phone(client, token, phone)
    secret = (await account(client, token, "totp", {"current_password": PASSWORD})).json()["secret"]
    enrolled = await account(client, token, "totp", {"current_password": PASSWORD, "secret": secret, "code": totp(secret)})
    assert enrolled.status_code == 200, enrolled.text

    # Off: only the authenticator app is offered, and asking for a text does nothing.
    off = (await password_grant(client, username, send_phone_code="true")).json()
    assert off["error"] == "mfa_required" and "sms_available" not in off

    await set_options(client, smsSecondFactorAllowed=True)
    offered = (await password_grant(client, username)).json()
    assert offered["error"] == "mfa_required" and offered["sms_available"] is True
    assert offered["phone_hint"].endswith(phone[-2:]) and phone not in str(offered)
    assert (await password_grant(client, username, "wrong", send_phone_code="true")).json()["error"] == "invalid_grant"
    await asyncio.sleep(61)  # the verification text was under a minute ago
    sent = (await password_grant(client, username, send_phone_code="true")).json()
    assert sent["error"] == "mfa_required" and "texted" in sent["error_description"]
    code = await last_code(phone, 2)
    bad = await password_grant(client, username, phone_code=f"{(int(code) + 1) % 1_000_000:06}")
    assert bad.json()["error"] == "invalid_grant"
    ok = await password_grant(client, username, phone_code=code)
    assert ok.status_code == 200, ok.text
    assert claims_of(ok.json()["access_token"])["amr"] == ["pwd", "sms", "mfa"]
    assert (await password_grant(client, username, phone_code=code)).json()["error"] == "invalid_grant"
    # Signing in with a texted code can't use a texted code again as its second factor.
    await asyncio.sleep(61)
    assert (await client.post(CODE_URL, json={"phone": phone})).status_code == 202
    by_phone = {"phone": phone, "phone_code": await last_code(phone, 3)}
    first = (await password_grant(client, "", "", **by_phone)).json()
    assert first["error"] == "mfa_required" and "sms_available" not in first


async def test_texted_code_instead_of_setting_up_an_app(client):
    username, token = await signed_in_user(client)
    phone = new_number()
    await add_phone(client, token, phone)
    await set_options(client, smsSecondFactorAllowed=True)
    step_up = {"acr_values": "2"}
    asked = (await password_grant(client, username, **step_up)).json()
    assert asked["error"] == "action_required" and asked["required_actions"] == ["CONFIGURE_TOTP"]
    assert asked["sms_available"] is True
    await asyncio.sleep(61)
    assert (await password_grant(client, username, send_phone_code="true", **step_up)).json()["error"] == "mfa_required"
    ok = await password_grant(client, username, phone_code=await last_code(phone, 2), **step_up)
    assert ok.status_code == 200, ok.text
    assert claims_of(ok.json()["access_token"])["acr"] == "2"


async def test_wrong_texted_codes_do_not_lock_the_account(client):
    username, token = await signed_in_user(client)
    phone = new_number()
    await add_phone(client, token, phone)
    await asyncio.sleep(61)
    assert (await client.post(CODE_URL, json={"phone": phone})).status_code == 202
    code = await last_code(phone, 2)
    wrong = f"{(int(code) + 1) % 1_000_000:06}"
    for _ in range(6):  # more than LOGIN_MAX_FAILURES: anyone who knows the number could send these
        assert (await password_grant(client, "", "", phone=phone, phone_code=wrong)).json()["error"] == "invalid_grant"
    assert (await password_grant(client, username)).status_code == 200


async def test_unused_sign_up_codes_are_capped(client):
    # Last in this file: SMS_SIGNUP_PER_HOUR=2 and no other test leaves an unused sign-up code.
    await set_options(client, phoneRegistrationAllowed=True)
    numbers = [new_number() for _ in range(3)]
    for n in numbers:
        assert (await client.post(CODE_URL, json={"phone": n})).status_code == 202
    await last_code(numbers[0])
    await last_code(numbers[1])
    await asyncio.sleep(2)
    assert await texts(numbers[2]) == []  # over the cap: same answer, no text
