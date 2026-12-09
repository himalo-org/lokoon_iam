"""Server-side sign-in for backends (BFF): the same flows as the TypeScript SDK's LokoonAuthClient.

The backend takes the user's form fields, calls auth-service, and keeps the tokens itself (e.g. in an
encrypted, httpOnly cookie or a server session), so they never reach the browser. Pass the visitor's
IP and User-Agent on every call: auth-service rate-limits per IP and shows both in the session list.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Literal

import httpx

from lokoon_auth.exceptions import AuthError

PASSWORD_GRANT = "password"
PASSKEY_GRANT = "urn:lokoon:params:oauth:grant-type:passkey"
SOCIAL_GRANT = "urn:lokoon:params:oauth:grant-type:social"
DEFAULT_SCOPES = ("openid", "profile", "email")


def totp_key(uri: str) -> str:
    """The key a person types into an authenticator app ("JBSW Y3DP ..."), from an otpauth:// link."""
    m = re.search(r"[?&]secret=([A-Z2-7]+)", uri, re.IGNORECASE)
    return re.sub(r"(.{4})(?=.)", r"\1 ", m.group(1).upper()) if m else ""


@dataclass(frozen=True)
class TokenSet:
    access_token: str
    expires_in: int
    refresh_token: str | None = None
    refresh_expires_in: int | None = None
    id_token: str | None = None
    scope: str | None = None


@dataclass(frozen=True)
class TotpSetup:
    secret: str  # send back as totp_secret
    uri: str
    qr_svg: str
    key: str  # what the person types into an authenticator app


class SignInError(AuthError):
    """auth-service refused or wants more. `error_code` says what:

    - ``invalid_grant``: wrong username/password/code.
    - ``mfa_required``: ask for ``otp`` (or ``recovery_code``; ``phone_code`` after ``send_phone_code``
      when ``sms_available``; a passkey when ``passkey_available``) and sign in again with the same fields.
    - ``action_required``: ``required_actions`` lists what the account needs, e.g. CONFIGURE_TOTP
      (show ``totp``, then sign in again with ``totp_secret=totp.secret`` and ``otp``), UPDATE_PASSWORD
      (``new_password``), VERIFY_EMAIL (the user must open the mailed link).
    - ``account_exists``, ``invalid_registration``, ``registration_disabled`` from sign_up().
    """

    status_code = 400
    error_code = "sign_in_failed"

    def __init__(self, error: str, description: str, status: int, body: dict[str, Any]) -> None:
        super().__init__(description, error_code=error, status_code=status, details=body)
        self.body = body
        self.required_actions: list[str] = list(body.get("required_actions") or [])
        self.sms_available = body.get("sms_available") is True
        self.phone_hint: str | None = body.get("phone_hint")
        self.passkey_available = body.get("passkey_available") is True
        self.passkey: dict[str, Any] | None = (
            {"options": body["passkey_options"], "state": body["passkey_state"]}
            if body.get("passkey_options") and isinstance(body.get("passkey_state"), str)
            else None
        )
        self.totp: TotpSetup | None = None
        if isinstance(body.get("totp_secret"), str):
            uri = str(body.get("totp_uri") or "")
            self.totp = TotpSetup(
                body["totp_secret"], uri, str(body.get("totp_qr_svg") or ""), totp_key(uri)
            )


@dataclass
class SignInClient:
    """``SignInClient("https://auth.lokoon.com/realms/lokoon", "places-web-bff", client_secret=...)``.

    ``client_secret`` is for a confidential client (a backend should be one). Every method takes
    ``client_ip`` and ``user_agent``: the visitor's, from your web framework's request.
    """

    issuer: str
    client_id: str
    client_secret: str | None = None
    scopes: tuple[str, ...] = DEFAULT_SCOPES
    timeout_seconds: float = 10.0
    async_client: httpx.AsyncClient | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        self.issuer = self.issuer.rstrip("/")
        self._oidc = f"{self.issuer}/protocol/openid-connect"
        self._actions = f"{self.issuer}/login-actions"

    async def sign_in(
        self,
        *,
        grant: Literal["password", "social", "passkey"] = "password",
        client_ip: str | None = None,
        user_agent: str | None = None,
        **fields: Any,
    ) -> TokenSet:
        """Fields go to auth-service as-is: ``username``, ``password``, ``otp``, ``recovery_code``,
        ``totp_secret``, ``new_password``, ``phone``, ``phone_code``, ``send_phone_code``,
        ``acr_values``; social: ``provider``, ``social_state``, ``id_token`` or ``code`` +
        ``redirect_uri``; passkey: ``passkey_state``, ``passkey_credential`` (dict).
        Raises SignInError; resend the same fields plus the answer it asks for.
        """
        grant_type = {"password": PASSWORD_GRANT, "social": SOCIAL_GRANT, "passkey": PASSKEY_GRANT}[
            grant
        ]
        form = {"grant_type": grant_type, "scope": " ".join(self.scopes)}
        for k, v in fields.items():
            if v is None or v is False:
                continue
            form[k] = json.dumps(v) if isinstance(v, dict) else "true" if v is True else str(v)
        return await self._token(form, client_ip, user_agent)

    async def refresh(
        self, refresh_token: str, *, client_ip: str | None = None, user_agent: str | None = None
    ) -> TokenSet:
        """New tokens. auth-service rotates refresh tokens: store the new one, never reuse the old
        (reuse is treated as theft and ends the session). SignInError ``invalid_grant`` = signed out."""
        got = await self._token(
            {"grant_type": "refresh_token", "refresh_token": refresh_token}, client_ip, user_agent
        )
        if got.refresh_token is None:
            got = TokenSet(**{**got.__dict__, "refresh_token": refresh_token})
        return got

    async def logout(self, refresh_token: str | None, id_token: str | None = None) -> None:
        """Revokes the refresh token and ends the server session. Best-effort: never raises."""
        if refresh_token:
            await self._post_quiet(
                f"{self._oidc}/revoke",
                {**self._client_auth(), "token": refresh_token, "token_type_hint": "refresh_token"},
            )
        if id_token:
            await self._post_quiet(f"{self._oidc}/logout", {"id_token_hint": id_token})

    async def sign_up(
        self,
        details: dict[str, Any],
        *,
        client_ip: str | None = None,
        user_agent: str | None = None,
    ) -> bool:
        """``details``: email, password, first_name, last_name (and phone/phone_code where the realm
        allows). Returns True when a verification link was mailed (sign-in then raises
        ``action_required`` VERIFY_EMAIL until it's opened)."""
        body = await self._json("register", details, client_ip, user_agent, "sign_up_failed")
        return body.get("verify_email") is True

    async def forgot_password(
        self, username: str, *, client_ip: str | None = None, user_agent: str | None = None
    ) -> None:
        """Mails a reset link. Same answer whether or not the account exists."""
        await self._json(
            "forgot-password",
            {"username": username},
            client_ip,
            user_agent,
            "forgot_password_failed",
        )

    async def request_phone_code(
        self, phone: str, *, client_ip: str | None = None, user_agent: str | None = None
    ) -> None:
        """Texts a sign-in code (E.164 number); then sign_in(phone=..., phone_code=...)."""
        await self._json("phone-code", {"phone": phone}, client_ip, user_agent, "phone_code_failed")

    async def start_social(self, *, client_ip: str | None = None) -> dict[str, str]:
        """``{"nonce", "state"}`` for the provider popup; then sign_in(grant="social", social_state=state, ...)."""
        body = await self._json("social", None, client_ip, None, "social_unavailable")
        return {"nonce": body["nonce"], "state": body["social_state"]}

    async def start_passkey(self, *, client_ip: str | None = None) -> dict[str, Any]:
        """``{"options", "state"}``: give options to the browser's navigator.credentials.get(), then
        sign_in(grant="passkey", passkey_state=state, passkey_credential=<its answer>)."""
        body = await self._json("passkey", None, client_ip, None, "passkey_unavailable")
        return {"options": body["options"], "state": body["passkey_state"]}

    async def sign_in_options(self) -> dict[str, Any]:
        """What the realm's sign-in form should offer (registration, phone, passkeys, social providers...)."""
        async with self._client() as c:
            r = await c.get(
                f"{self._actions}/sign-in-options", headers={"Accept": "application/json"}
            )
        if r.status_code >= 400:
            raise SignInError(
                "sign_in_options_failed",
                f"Could not load sign-in options ({r.status_code})",
                r.status_code,
                {},
            )
        return r.json()

    # --- internals ---

    def _client_auth(self) -> dict[str, str]:
        auth = {"client_id": self.client_id}
        if self.client_secret:
            auth["client_secret"] = self.client_secret
        return auth

    @staticmethod
    def _headers(client_ip: str | None, user_agent: str | None) -> dict[str, str]:
        h = {"Accept": "application/json"}
        if client_ip:
            h["X-Real-IP"] = client_ip  # trusted only from private networks (your backend)
        if user_agent:
            h["User-Agent"] = user_agent
        return h

    def _client(self) -> httpx.AsyncClient:
        if self.async_client is not None:
            return _Borrowed(self.async_client)  # type: ignore[return-value]
        return httpx.AsyncClient(timeout=self.timeout_seconds)

    async def _token(
        self, form: dict[str, str], client_ip: str | None, user_agent: str | None
    ) -> TokenSet:
        async with self._client() as c:
            r = await c.post(
                f"{self._oidc}/token",
                data={**form, **self._client_auth()},
                headers=self._headers(client_ip, user_agent),
            )
        body = _body(r)
        if r.status_code >= 400 or not body.get("access_token"):
            raise SignInError(
                str(body.get("error") or "sign_in_failed"),
                str(body.get("error_description") or f"Sign-in failed ({r.status_code})"),
                r.status_code,
                body,
            )
        return TokenSet(
            access_token=body["access_token"],
            expires_in=int(body.get("expires_in") or 0),
            refresh_token=body.get("refresh_token"),
            refresh_expires_in=body.get("refresh_expires_in"),
            id_token=body.get("id_token"),
            scope=body.get("scope"),
        )

    async def _json(
        self,
        action: str,
        payload: dict[str, Any] | None,
        client_ip: str | None,
        user_agent: str | None,
        fallback: str,
    ) -> dict[str, Any]:
        async with self._client() as c:
            r = await c.post(
                f"{self._actions}/{action}",
                json=payload,
                headers=self._headers(client_ip, user_agent),
            )
        body = _body(r)
        if r.status_code >= 400:
            raise SignInError(
                str(body.get("error") or fallback),
                str(body.get("error_description") or f"{fallback} ({r.status_code})"),
                r.status_code,
                body,
            )
        return body

    async def _post_quiet(self, url: str, form: dict[str, str]) -> None:
        try:
            async with self._client() as c:
                await c.post(url, data=form)
        except httpx.HTTPError:
            pass


def _body(r: httpx.Response) -> dict[str, Any]:
    try:
        b = r.json()
        return b if isinstance(b, dict) else {}
    except ValueError:
        return {}


class _Borrowed:
    """Use a caller-owned AsyncClient in ``async with`` without closing it."""

    def __init__(self, c: httpx.AsyncClient) -> None:
        self.c = c

    async def __aenter__(self) -> httpx.AsyncClient:
        return self.c

    async def __aexit__(self, *_: object) -> None:
        return None
