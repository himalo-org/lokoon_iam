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


@pytest.mark.asyncio
async def test_session_and_user_revocation_reject_older_tokens_only() -> None:
    """iam-management-api revokes `user:<id>` and session ids; tokens issued before that must be
    rejected, while a fresh sign-in afterwards still works."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict.update(kid="rev-kid", use="sig", alg="RS256")
    issuer = "https://auth.lokoon.local/realms/lokoon"
    cache = JWKSCache(
        f"{issuer}/certs",
        async_client=httpx.AsyncClient(
            transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"keys": [jwk_dict]}))
        ),
    )
    rev = RevokedTokenBloomFilter()
    validator = JWTValidator(
        AuthConfig(issuer=issuer, jwks_url=f"{issuer}/certs", audiences=("api",)),
        jwks_cache=cache,
        revocation_filter=rev,
    )
    now = int(time.time())

    def mint(sub: str, sid: str, iat: int) -> str:
        return jwt.encode(
            {"iss": issuer, "aud": "api", "sub": sub, "sid": sid, "jti": f"j-{sub}-{sid}-{iat}",
             "iat": iat, "exp": iat + 300, "typ": "Bearer"},
            private_key, algorithm="RS256", headers={"kid": "rev-kid"},
        )

    rev.revoke("sess-1", at=now)
    rev.revoke("user:u-2", at=now)
    for token in (mint("u-1", "sess-1", now - 10), mint("u-2", "sess-9", now - 10)):
        with pytest.raises(TokenInvalidError, match="revoked"):
            await validator.validate_token(token)
        with pytest.raises(TokenInvalidError, match="revoked"):
            validator.validate_token_sync(token)
    # New sign-ins after the revocation, and unrelated sessions, are fine.
    assert (await validator.validate_token(mint("u-2", "sess-10", now + 1))).subject == "u-2"
    assert (await validator.validate_token(mint("u-1", "sess-2", now - 10))).subject == "u-1"


def test_revocation_record_is_bounded() -> None:
    rev = RevokedTokenBloomFilter(retention_seconds=60)
    old = time.time() - 3600
    for i in range(3000):
        rev.revoke(f"old-{i}", at=old)
    rev.revoke("fresh")
    assert len(rev._revoked_at) < 3000  # expired entries were pruned
    assert rev.is_revoked_sync("fresh") and not rev.is_revoked_sync("old-1")


def test_revocation_events_from_the_bus() -> None:
    from datetime import UTC, datetime

    rev = RevokedTokenBloomFilter()
    now = time.time()
    ts = datetime.fromtimestamp(now, tz=UTC).isoformat()
    assert rev.apply_event({"event_type": "iam.session.revoked", "timestamp": ts,
                            "payload": {"user_id": "u1", "session_id": "s1", "revoke_all": False}})
    assert rev.apply_event({"event_type": "iam.session.revoked", "timestamp": ts,
                            "payload": {"user_id": "u2", "revoke_all": True}})
    assert rev.apply_event({"event_type": "iam.user.suspended", "timestamp": ts, "payload": {"user_id": "u3"}})
    assert not rev.apply_event({"event_type": "iam.user.created", "payload": {"user_id": "u4"}})
    assert not rev.apply_event({"event_type": "iam.session.revoked", "payload": "junk"})
    assert rev.is_revoked_sync("s1", now - 5) and rev.is_revoked_sync("user:u2", now - 5)
    assert rev.is_revoked_sync("user:u3", now - 5)
    # Signed in after the event time (even if delivery was slower): still valid.
    assert not rev.is_revoked_sync("user:u2", now + 1)
