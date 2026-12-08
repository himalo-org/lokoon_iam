"""M2M client_credentials token provider and RFC 8693 delegated token exchange helper."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass

import httpx

from lokoon_auth.context import get_correlation_id
from lokoon_auth.exceptions import AuthError


class TokenEndpointError(AuthError):
    status_code = 502
    error_code = "token_endpoint_error"


@dataclass(frozen=True)
class TokenResponse:
    access_token: str
    token_type: str
    expires_in: int
    scope: str | None = None


def _retry_after(resp: httpx.Response) -> float | None:
    """Seconds to wait before one retry of a 429/503 (at most 2), else None."""
    if resp.status_code not in (429, 503):
        return None
    try:
        secs = float(resp.headers.get("retry-after", "1"))
    except ValueError:
        secs = 1.0
    return secs if 0 <= secs <= 2 else None


class ClientCredentialsTokenProvider:
    """Async M2M token provider using OAuth2 client_credentials with proactive refresh."""

    def __init__(
        self,
        token_url: str,
        client_id: str,
        client_secret: str,
        *,
        scopes: tuple[str, ...] | list[str] = (),
        audience: str | None = None,
        refresh_margin_seconds: int = 30,
        timeout_seconds: float = 5.0,
        async_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.token_url = token_url
        self.client_id = client_id
        self.client_secret = client_secret
        self.scopes = tuple(scopes)
        self.audience = audience
        self.refresh_margin_seconds = refresh_margin_seconds
        self.timeout_seconds = timeout_seconds
        self._async_client = async_client

        self._lock = asyncio.Lock()
        self._access_token: str | None = None
        self._expires_at: float = 0.0

    def _is_valid(self, now: float) -> bool:
        return self._access_token is not None and now < self._expires_at

    async def get_token(self, *, force_refresh: bool = False) -> str:
        now = time.monotonic()
        if not force_refresh and self._is_valid(now):
            assert self._access_token is not None
            return self._access_token

        async with self._lock:
            now = time.monotonic()
            if not force_refresh and self._is_valid(now):
                assert self._access_token is not None
                return self._access_token

            data: dict[str, str] = {
                "grant_type": "client_credentials",
                "client_id": self.client_id,
                "client_secret": self.client_secret,
            }
            if self.scopes:
                data["scope"] = " ".join(self.scopes)
            if self.audience:
                data["audience"] = self.audience

            headers: dict[str, str] = {}
            cid = get_correlation_id()
            if cid:
                headers["X-Correlation-ID"] = cid

            try:
                for attempt in range(2):
                    if self._async_client is not None:
                        resp = await self._async_client.post(
                            self.token_url, data=data, headers=headers, timeout=self.timeout_seconds
                        )
                    else:
                        async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                            resp = await client.post(self.token_url, data=data, headers=headers)
                    wait = _retry_after(resp)
                    if wait is None or attempt:
                        break
                    await asyncio.sleep(wait)  # overloaded/rate-limited: one retry
                resp.raise_for_status()
                body = resp.json()
            except Exception as exc:
                raise TokenEndpointError(f"M2M client_credentials token request failed: {exc}") from exc

            access_token = body.get("access_token")
            if not isinstance(access_token, str) or not access_token:
                raise TokenEndpointError("Token endpoint response missing access_token")
            expires_in = int(body.get("expires_in", 300))

            self._access_token = access_token
            # Refresh `refresh_margin_seconds` early, but cache short-lived tokens for half their life.
            margin = min(self.refresh_margin_seconds, max(expires_in, 1) / 2)
            self._expires_at = time.monotonic() + max(expires_in, 1) - margin
            return access_token

    def invalidate(self) -> None:
        self._access_token = None
        self._expires_at = 0.0


class TokenExchangeClient:
    """RFC 8693 OAuth 2.0 delegated Token Exchange helper."""

    GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"
    ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"

    def __init__(
        self,
        token_url: str,
        client_id: str,
        client_secret: str,
        *,
        timeout_seconds: float = 5.0,
        async_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.token_url = token_url
        self.client_id = client_id
        self.client_secret = client_secret
        self.timeout_seconds = timeout_seconds
        self._async_client = async_client

    async def exchange_token(
        self,
        *,
        subject_token: str,
        audience: str,
        scopes: tuple[str, ...] | list[str] = (),
        subject_token_type: str = ACCESS_TOKEN_TYPE,
        requested_token_type: str = ACCESS_TOKEN_TYPE,
    ) -> TokenResponse:
        if not subject_token:
            raise ValueError("subject_token must be non-empty")

        data: dict[str, str] = {
            "grant_type": self.GRANT_TYPE,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "subject_token": subject_token,
            "subject_token_type": subject_token_type,
            "requested_token_type": requested_token_type,
            "audience": audience,
        }
        if scopes:
            data["scope"] = " ".join(scopes)

        headers: dict[str, str] = {}
        cid = get_correlation_id()
        if cid:
            headers["X-Correlation-ID"] = cid

        try:
            if self._async_client is not None:
                resp = await self._async_client.post(
                    self.token_url, data=data, headers=headers, timeout=self.timeout_seconds
                )
            else:
                async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                    resp = await client.post(self.token_url, data=data, headers=headers)
            resp.raise_for_status()
            body = resp.json()
        except Exception as exc:
            raise TokenEndpointError(f"Delegated token exchange failed: {exc}") from exc

        access_token = body.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise TokenEndpointError("Token exchange response missing access_token")

        return TokenResponse(
            access_token=access_token,
            token_type=str(body.get("token_type", "Bearer")),
            expires_in=int(body.get("expires_in", 300)),
            scope=body.get("scope"),
        )
