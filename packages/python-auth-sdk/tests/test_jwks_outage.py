"""IAM outage behaviour: once keys are cached, a Keycloak outage must not slow or break validation."""

from __future__ import annotations

import asyncio
import json
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from lokoon_auth import JWKSCache
from lokoon_auth.exceptions import JWKSFetchError

JWKS_URL = "https://auth.lokoon.local/realms/lokoon/protocol/openid-connect/certs"


def _jwk() -> dict:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    jwk.update(kid="outage-kid", use="sig", alg="RS256")
    return jwk


class FlakyIdP:
    """Healthy until `down` is set; then either refuses connections or hangs."""

    def __init__(self, hang_seconds: float = 0.0) -> None:
        self.jwk = _jwk()
        self.down = False
        self.hang_seconds = hang_seconds
        self.calls = 0

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        if self.down:
            if self.hang_seconds:
                await asyncio.sleep(self.hang_seconds)
            raise httpx.ConnectError("keycloak down", request=request)
        return httpx.Response(200, json={"keys": [self.jwk]})


def _cache(idp: FlakyIdP) -> JWKSCache:
    # ttl 0 => cache is always "expired", the worst case for an outage
    return JWKSCache(JWKS_URL, ttl_seconds=0, min_refresh_interval_seconds=60,
                     async_client=httpx.AsyncClient(transport=httpx.MockTransport(idp)))


@pytest.mark.asyncio
async def test_outage_serves_cached_keys_without_retrying_every_request() -> None:
    idp = FlakyIdP()
    cache = _cache(idp)
    await cache.get_signing_key("outage-kid")
    idp.down = True
    cache._last_refresh_attempt_at -= 120  # TTL and retry interval have both elapsed

    for _ in range(20):
        assert (await cache.get_signing_key("outage-kid")).key_id == "outage-kid"

    assert idp.calls == 2, f"expected 1 warm-up + 1 failed refresh, got {idp.calls} IdP calls"


@pytest.mark.asyncio
async def test_requests_do_not_queue_behind_a_hung_refresh() -> None:
    idp = FlakyIdP(hang_seconds=1.0)
    cache = _cache(idp)
    await cache.get_signing_key("outage-kid")
    idp.down = True

    hung = asyncio.create_task(cache.get_signing_key("outage-kid"))  # holds the refresh lock ~1s
    await asyncio.sleep(0.05)
    start = time.perf_counter()
    assert (await cache.get_signing_key("outage-kid")).key_id == "outage-kid"
    assert time.perf_counter() - start < 0.2, "request waited behind the hung JWKS refresh"
    assert (await hung).key_id == "outage-kid"


@pytest.mark.asyncio
async def test_cold_cache_during_outage_still_fails_closed() -> None:
    idp = FlakyIdP()
    idp.down = True
    with pytest.raises(JWKSFetchError):
        await _cache(idp).get_signing_key("outage-kid")
