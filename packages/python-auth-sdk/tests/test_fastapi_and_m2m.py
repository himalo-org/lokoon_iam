"""FastAPI auth dependencies, correlation ID middleware, and M2M / token-exchange tests."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from lokoon_auth import (
    AuthConfig,
    AuthenticatedPrincipal,
    ClientCredentialsTokenProvider,
    JWKSCache,
    JWTValidator,
    LokoonFastAPIAuth,
    TokenExchangeClient,
    get_correlation_id,
    set_correlation_id,
)


def _setup_validator() -> tuple[JWTValidator, Any]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    jwk.update({"kid": "k1", "use": "sig", "alg": "RS256"})

    transport = httpx.MockTransport(lambda _req: httpx.Response(200, json={"keys": [jwk]}))
    cfg = AuthConfig(
        issuer="https://auth.lokoon.local/realms/lokoon",
        jwks_url="https://auth.lokoon.local/certs",
        audiences=["lokoon-places-api"],
    )
    cache = JWKSCache(cfg.jwks_url, async_client=httpx.AsyncClient(transport=transport))
    return JWTValidator(cfg, cache), priv


def _sign(priv: Any, *, roles: list[str], permissions: list[str], scope: str) -> str:
    now = int(time.time())
    claims = {
        "sub": "u-100",
        "iss": "https://auth.lokoon.local/realms/lokoon",
        "aud": "lokoon-places-api",
        "iat": now,
        "exp": now + 300,
        "typ": "Bearer",
        "scope": scope,
        "realm_access": {"roles": roles},
        "permissions": permissions,
    }
    return jwt.encode(claims, priv, algorithm="RS256", headers={"kid": "k1"})


def test_fastapi_dependencies_and_structured_errors() -> None:
    validator, priv = _setup_validator()
    auth = LokoonFastAPIAuth(validator)

    app = FastAPI()
    auth.configure_app(app)

    @app.get("/me")
    async def me(principal: AuthenticatedPrincipal = Depends(auth.require_auth())) -> dict[str, Any]:
        return {"sub": principal.subject, "cid": get_correlation_id()}

    @app.get("/admin")
    async def admin(
        principal: AuthenticatedPrincipal = Depends(auth.require_roles("platform_admin")),
    ) -> dict[str, str]:
        return {"sub": principal.subject}

    @app.get("/publish")
    async def publish(
        principal: AuthenticatedPrincipal = Depends(auth.require_permissions("places:publish")),
    ) -> dict[str, str]:
        return {"sub": principal.subject}

    @app.get("/scoped")
    async def scoped(
        principal: AuthenticatedPrincipal = Depends(auth.require_scopes("places:write")),
    ) -> dict[str, str]:
        return {"sub": principal.subject}

    client = TestClient(app)

    # 1. Missing token -> structured 401 with WWW-Authenticate & X-Correlation-ID
    r_missing = client.get("/me", headers={"X-Correlation-ID": "trace-abc-123"})
    assert r_missing.status_code == 401
    assert r_missing.headers["x-correlation-id"] == "trace-abc-123"
    assert "Bearer" in r_missing.headers["www-authenticate"]
    assert r_missing.json()["error"] == "token_missing"
    assert r_missing.json()["correlation_id"] == "trace-abc-123"

    # 2. Valid user token -> 200 on /me, 403 on /admin /publish /scoped
    user_tok = _sign(priv, roles=["user"], permissions=["places:read"], scope="openid places:read")
    r_me = client.get("/me", headers={"Authorization": f"Bearer {user_tok}"})
    assert r_me.status_code == 200
    assert r_me.json()["sub"] == "u-100"
    assert r_me.headers["x-correlation-id"] == r_me.json()["cid"]

    r_admin_403 = client.get("/admin", headers={"Authorization": f"Bearer {user_tok}"})
    assert r_admin_403.status_code == 403
    assert r_admin_403.json()["error"] == "insufficient_permissions"

    r_perm_403 = client.get("/publish", headers={"Authorization": f"Bearer {user_tok}"})
    assert r_perm_403.status_code == 403

    r_scope_403 = client.get("/scoped", headers={"Authorization": f"Bearer {user_tok}"})
    assert r_scope_403.status_code == 403

    # 3. Privileged token succeeds
    admin_tok = _sign(
        priv,
        roles=["platform_admin"],
        permissions=["places:publish"],
        scope="openid places:write",
    )
    assert client.get("/admin", headers={"Authorization": f"Bearer {admin_tok}"}).status_code == 200
    assert client.get("/publish", headers={"Authorization": f"Bearer {admin_tok}"}).status_code == 200
    assert client.get("/scoped", headers={"Authorization": f"Bearer {admin_tok}"}).status_code == 200


async def test_m2m_client_credentials_and_token_exchange() -> None:
    calls = {"m2m": 0, "exchange": 0}
    seen_headers: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(dict(request.headers))
        body_text = request.content.decode("utf-8")
        if "client_credentials" in body_text:
            calls["m2m"] += 1
            return httpx.Response(
                200,
                json={"access_token": f"m2m-token-{calls['m2m']}", "token_type": "Bearer", "expires_in": 300},
            )
        calls["exchange"] += 1
        assert "token-exchange" in body_text
        assert "audience=lokoon-user-service" in body_text
        return httpx.Response(
            200,
            json={"access_token": "delegated-token-1", "token_type": "Bearer", "expires_in": 120},
        )

    async_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    set_correlation_id("cid-m2m-1")

    provider = ClientCredentialsTokenProvider(
        "https://auth.lokoon.local/token",
        "lokoon-places-api",
        "secret-xyz",
        scopes=["users:read"],
        async_client=async_client,
    )
    tokens = await asyncio.gather(*[provider.get_token() for _ in range(5)])
    assert tokens == ["m2m-token-1"] * 5
    assert calls["m2m"] == 1
    assert seen_headers[0]["x-correlation-id"] == "cid-m2m-1"

    exchanger = TokenExchangeClient(
        "https://auth.lokoon.local/token",
        "lokoon-places-api",
        "secret-xyz",
        async_client=async_client,
    )
    exchanged = await exchanger.exchange_token(
        subject_token="user-access-token",
        audience="lokoon-user-service",
        scopes=["profile:read"],
    )
    assert exchanged.access_token == "delegated-token-1"
    assert calls["exchange"] == 1


async def test_m2m_retries_overload_once_and_caches_short_tokens() -> None:
    calls = 0

    def handler(_req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(503, headers={"Retry-After": "0"}, text="overloaded")
        return httpx.Response(200, json={"access_token": "t1", "expires_in": 20})

    provider = ClientCredentialsTokenProvider(
        "https://auth.lokoon.local/token", "c", "s",
        async_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    assert await provider.get_token() == "t1"
    assert await provider.get_token() == "t1"
    assert calls == 2  # one retry, then the 20 s token is served from cache
