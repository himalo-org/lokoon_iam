import json
from urllib.parse import parse_qs

import httpx
import pytest
from lokoon_auth import SignInClient, SignInError

ISSUER = "https://auth.example/realms/lokoon"


def client(handler):
    return SignInClient(
        ISSUER,
        "places-bff",
        client_secret="s3cret",
        async_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )


async def test_password_sign_in_sends_form_secret_and_visitor():
    seen = {}

    def handler(req: httpx.Request):
        seen["url"] = str(req.url)
        seen["form"] = {k: v[0] for k, v in parse_qs(req.content.decode()).items()}
        seen["ip"], seen["ua"] = req.headers.get("x-real-ip"), req.headers.get("user-agent")
        return httpx.Response(
            200,
            json={"access_token": "at", "refresh_token": "rt", "id_token": "it", "expires_in": 300},
        )

    tokens = await client(handler).sign_in(
        username="ada",
        password="pw",
        send_phone_code=False,
        client_ip="203.0.113.9",
        user_agent="Firefox/1",
    )
    assert tokens.access_token == "at" and tokens.refresh_token == "rt" and tokens.expires_in == 300
    assert seen["url"] == f"{ISSUER}/protocol/openid-connect/token"
    assert seen["form"] == {
        "grant_type": "password",
        "scope": "openid profile email",
        "username": "ada",
        "password": "pw",
        "client_id": "places-bff",
        "client_secret": "s3cret",
    }
    assert (seen["ip"], seen["ua"]) == ("203.0.113.9", "Firefox/1")


async def test_authenticator_setup_is_a_typed_error():
    def handler(_req):
        return httpx.Response(
            400,
            json={
                "error": "action_required",
                "error_description": "Set up an authenticator",
                "required_actions": ["CONFIGURE_TOTP"],
                "totp_secret": "raw",
                "totp_uri": "otpauth://totp/Lokoon:ada?secret=JBSWY3DPEHPK3PXP&issuer=Lokoon",
                "totp_qr_svg": "<svg/>",
            },
        )

    with pytest.raises(SignInError) as e:
        await client(handler).sign_in(username="ada", password="pw")
    err = e.value
    assert err.error_code == "action_required" and err.status_code == 400
    assert err.required_actions == ["CONFIGURE_TOTP"]
    assert (
        err.totp is not None and err.totp.secret == "raw" and err.totp.key == "JBSW Y3DP EHPK 3PXP"
    )


async def test_social_and_passkey_grants_and_json_credential():
    forms = []

    def handler(req):
        forms.append({k: v[0] for k, v in parse_qs(req.content.decode()).items()})
        return httpx.Response(200, json={"access_token": "at", "expires_in": 60})

    c = client(handler)
    await c.sign_in(grant="social", provider="google", social_state="st", id_token="g")
    await c.sign_in(grant="passkey", passkey_state="ps", passkey_credential={"id": "k1"})
    assert forms[0]["grant_type"].endswith(":social") and forms[0]["provider"] == "google"
    assert forms[1]["grant_type"].endswith(":passkey") and json.loads(
        forms[1]["passkey_credential"]
    ) == {"id": "k1"}


async def test_refresh_keeps_old_refresh_token_when_not_rotated():
    def handler(_req):
        return httpx.Response(200, json={"access_token": "at2", "expires_in": 60})

    got = await client(handler).refresh("rt1")
    assert (got.access_token, got.refresh_token) == ("at2", "rt1")


async def test_sign_up_forgot_password_and_errors():
    calls = []

    def handler(req):
        calls.append((req.url.path.rsplit("/", 1)[1], json.loads(req.content or b"null")))
        if req.url.path.endswith("/register") and calls[-1][1]["email"] == "taken@x.io":
            return httpx.Response(
                409, json={"error": "account_exists", "error_description": "Account exists"}
            )
        if req.url.path.endswith("/register"):
            return httpx.Response(201, json={"verify_email": True})
        return httpx.Response(204)

    c = client(handler)
    assert await c.sign_up({"email": "new@x.io", "password": "Long-enough-1"}) is True
    await c.forgot_password("new@x.io")
    with pytest.raises(SignInError) as e:
        await c.sign_up({"email": "taken@x.io", "password": "x"})
    assert e.value.error_code == "account_exists" and e.value.status_code == 409
    assert [n for n, _ in calls] == ["register", "forgot-password", "register"]


async def test_logout_is_best_effort():
    paths = []

    def handler(req):
        paths.append(req.url.path.rsplit("/", 1)[1])
        raise httpx.ConnectError("down")

    await client(handler).logout("rt", "it")  # must not raise
    assert paths == ["revoke", "logout"]
