"""Unit and security tests for Bloom filters and JWT revocation pre-filtering."""

from __future__ import annotations

import json
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from lokoon_auth import (
    AuthConfig,
    BloomFilter,
    BreachedPasswordBloomFilter,
    JWKSCache,
    JWTValidator,
    RevokedTokenBloomFilter,
    ScalableBloomFilter,
    TokenInvalidError,
)


def test_bloom_filter_zero_false_negatives_and_serialization() -> None:
    bf = BloomFilter(capacity=1_000, error_rate=0.001)
    inserted = [f"item-{i}" for i in range(500)]
    bf.update(inserted)

    assert len(bf) == 500
    for item in inserted:
        assert item in bf

    raw = bf.to_bytes()
    restored = BloomFilter.from_bytes(raw)
    assert len(restored) == 500
    for item in inserted:
        assert restored.might_contain(item)

    false_positives = sum(1 for i in range(1_000) if f"absent-{i}" in restored)
    assert false_positives < 10
    assert restored.estimated_false_positive_rate < 0.01


def test_scalable_bloom_filter_expands_capacity() -> None:
    sbf = ScalableBloomFilter(initial_capacity=50, error_rate=0.01)
    for i in range(250):
        sbf.add(f"jti-{i}")

    assert sbf.slice_count >= 2
    assert 240 <= len(sbf) <= 250
    for i in range(250):
        assert f"jti-{i}" in sbf


def test_breached_password_bloom_filter() -> None:
    bp = BreachedPasswordBloomFilter(initial_capacity=1_000)
    bp.add_password("Password123!")
    assert bp.might_be_breached("Password123!") is True
    assert bp.might_be_breached("correct-horse-battery-staple-99123!") is False


@pytest.mark.asyncio
async def test_jwt_validator_revoked_token_bloom_prefilter() -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict["kid"] = "bloom-kid-1"
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"

    issuer = "https://auth.lokoon.local/realms/lokoon"
    jwks_url = f"{issuer}/protocol/openid-connect/certs"
    cache = JWKSCache(
        jwks_url,
        async_client=httpx.AsyncClient(
            transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"keys": [jwk_dict]}))
        ),
    )

    exact_calls = 0

    async def _exact_check(jti: str) -> bool:
        nonlocal exact_calls
        exact_calls += 1
        return jti == "revoked-by-redis"

    rev_filter = RevokedTokenBloomFilter(exact_verifier=_exact_check)
    rev_filter.revoke("revoked-local-jti")
    # Simulate a Bloom hit without local entry by seeding underlying bloom only
    rev_filter._bloom.add("false-positive-jti")

    validator = JWTValidator(
        AuthConfig(issuer=issuer, jwks_url=jwks_url, audiences=("lokoon-places-api",)),
        jwks_cache=cache,
        revocation_filter=rev_filter,
    )

    now = int(time.time())

    def _mint(jti: str) -> str:
        return jwt.encode(
            {
                "iss": issuer,
                "aud": "lokoon-places-api",
                "sub": "user-1",
                "jti": jti,
                "iat": now,
                "exp": now + 300,
                "typ": "Bearer",
            },
            private_key,
            algorithm="RS256",
            headers={"kid": "bloom-kid-1"},
        )

    # 1. Clean token skips exact verifier (Bloom miss -> 0 exact calls)
    principal = await validator.validate_token(_mint("clean-jti-1"))
    assert principal.subject == "user-1"
    assert exact_calls == 0

    # 2. Bloom false-positive triggers exact verifier, confirms not revoked, and succeeds
    principal_fp = await validator.validate_token(_mint("false-positive-jti"))
    assert principal_fp.subject == "user-1"
    assert exact_calls == 1

    # 3. Truly revoked JTI is rejected immediately
    with pytest.raises(TokenInvalidError, match="revoked"):
        await validator.validate_token(_mint("revoked-local-jti"))
