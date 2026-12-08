"""Comprehensive unit and security tests for JWKS cache and JWT validator."""

from __future__ import annotations

import asyncio
import base64
import json
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from lokoon_auth import (
    AuthConfig,
    InvalidAlgorithmError,
    InvalidAudienceError,
    InvalidIssuerError,
    InvalidSignatureError,
    InvalidTokenTypeError,
    JWKSCache,
    JWTValidator,
    KeyNotFoundError,
    TokenExpiredError,
    TokenInvalidError,
    TokenNotYetValidError,
)


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _generate_rsa_pair(kid: str) -> tuple[Any, dict[str, Any]]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict["kid"] = kid
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"
    return private_key, jwk_dict


def _generate_ec_pair(kid: str) -> tuple[Any, dict[str, Any]]:
    private_key = ec.generate_private_key(ec.SECP256R1())
    jwk_dict = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict["kid"] = kid
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "ES256"
    return private_key, jwk_dict


def _base_claims(
    *,
    issuer: str = "https://auth.lokoon.local/realms/lokoon",
    audience: str | list[str] = "lokoon-places-api",
    exp_offset: int = 300,
    nbf_offset: int = -5,
    typ: str = "Bearer",
) -> dict[str, Any]:
    now = int(time.time())
    return {
        "sub": "user-uuid-123",
        "iss": issuer,
        "aud": audience,
        "iat": now,
        "nbf": now + nbf_offset,
        "exp": now + exp_offset,
        "typ": typ,
        "azp": "lokoon-places-web",
        "preferred_username": "alice",
        "email": "alice@lokoon.io",
        "email_verified": True,
        "scope": "openid profile email places:read",
        "realm_access": {"roles": ["user", "developer"]},
        "resource_access": {
            "lokoon-places-api": {"roles": ["places.editor"]},
        },
        "permissions": ["places:write", "places:read"],
        "organization_id": "org-42",
        "organization_roles": ["organization.admin"],
        "global_user_id": "global-u-123",
    }


@pytest.fixture
def rsa_keys() -> tuple[Any, dict[str, Any]]:
    return _generate_rsa_pair("rsa-key-1")


@pytest.fixture
def ec_keys() -> tuple[Any, dict[str, Any]]:
    return _generate_ec_pair("ec-key-1")


def _make_validator(jwks_payloads: list[dict[str, Any]]) -> tuple[JWTValidator, dict[str, int]]:
    calls = {"count": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        idx = min(calls["count"], len(jwks_payloads) - 1)
        calls["count"] += 1
        return httpx.Response(200, json=jwks_payloads[idx])

    async_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    sync_client = httpx.Client(transport=httpx.MockTransport(handler))
    config = AuthConfig(
        issuer="https://auth.lokoon.local/realms/lokoon",
        jwks_url="https://auth.lokoon.local/realms/lokoon/protocol/openid-connect/certs",
        audiences=["lokoon-places-api", "lokoon-events-api"],
        jwks_min_refresh_interval_seconds=0,
    )
    cache = JWKSCache(
        config.jwks_url,
        ttl_seconds=300,
        min_refresh_interval_seconds=0,
        async_client=async_client,
        sync_client=sync_client,
    )
    return JWTValidator(config, cache), calls


async def test_valid_rs256_and_es256_tokens_and_claim_extraction(
    rsa_keys: tuple[Any, dict[str, Any]], ec_keys: tuple[Any, dict[str, Any]]
) -> None:
    rsa_priv, rsa_jwk = rsa_keys
    ec_priv, ec_jwk = ec_keys
    validator, calls = _make_validator([{"keys": [rsa_jwk, ec_jwk]}])

    rsa_token = jwt.encode(
        _base_claims(), rsa_priv, algorithm="RS256", headers={"kid": "rsa-key-1"}
    )
    principal = await validator.validate_token(rsa_token)
    assert principal.subject == "user-uuid-123"
    assert principal.global_user_id == "global-u-123"
    assert principal.username == "alice"
    assert principal.has_role("user")
    assert principal.has_role("places.editor", client_id="lokoon-places-api")
    assert principal.has_role("organization.admin")
    assert principal.has_permission("places:write")
    assert principal.has_scope("places:read")
    assert principal.organization_id == "org-42"

    ec_token = jwt.encode(
        _base_claims(audience="lokoon-events-api"),
        ec_priv,
        algorithm="ES256",
        headers={"kid": "ec-key-1"},
    )
    ec_principal = await validator.validate_token(ec_token)
    assert ec_principal.audiences == ("lokoon-events-api",)
    # Cached JWKS should only have fetched once
    assert calls["count"] == 1


async def test_security_rejections(rsa_keys: tuple[Any, dict[str, Any]]) -> None:
    rsa_priv, rsa_jwk = rsa_keys
    other_priv, _ = _generate_rsa_pair("rsa-key-1")
    validator, _ = _make_validator([{"keys": [rsa_jwk]}])

    # 1. Invalid signature
    bad_sig_token = jwt.encode(
        _base_claims(), other_priv, algorithm="RS256", headers={"kid": "rsa-key-1"}
    )
    with pytest.raises(InvalidSignatureError):
        await validator.validate_token(bad_sig_token)

    # 2. Expired token
    expired_token = jwt.encode(
        _base_claims(exp_offset=-120), rsa_priv, algorithm="RS256", headers={"kid": "rsa-key-1"}
    )
    with pytest.raises(TokenExpiredError):
        await validator.validate_token(expired_token)

    # 3. Not-yet-valid token (nbf in future)
    future_token = jwt.encode(
        _base_claims(nbf_offset=120), rsa_priv, algorithm="RS256", headers={"kid": "rsa-key-1"}
    )
    with pytest.raises(TokenNotYetValidError):
        await validator.validate_token(future_token)

    # 4. Wrong issuer
    wrong_iss_token = jwt.encode(
        _base_claims(issuer="https://evil.example.com"),
        rsa_priv,
        algorithm="RS256",
        headers={"kid": "rsa-key-1"},
    )
    with pytest.raises(InvalidIssuerError):
        await validator.validate_token(wrong_iss_token)

    # 5. Wrong audience
    wrong_aud_token = jwt.encode(
        _base_claims(audience="other-service"),
        rsa_priv,
        algorithm="RS256",
        headers={"kid": "rsa-key-1"},
    )
    with pytest.raises(InvalidAudienceError):
        await validator.validate_token(wrong_aud_token)

    # 6. ID token rejected as access token (typ=ID)
    id_token = jwt.encode(
        _base_claims(typ="ID"), rsa_priv, algorithm="RS256", headers={"kid": "rsa-key-1"}
    )
    with pytest.raises(InvalidTokenTypeError):
        await validator.validate_token(id_token)

    # 7. ID token with at_hash rejected even if typ=Bearer
    claims_with_at_hash = _base_claims(typ="Bearer")
    claims_with_at_hash["at_hash"] = "fake-at-hash"
    id_token_at_hash = jwt.encode(
        claims_with_at_hash, rsa_priv, algorithm="RS256", headers={"kid": "rsa-key-1"}
    )
    with pytest.raises(InvalidTokenTypeError):
        await validator.validate_token(id_token_at_hash)

    # 8. alg=none rejected
    alg_none_header = _b64u(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    alg_none_payload = _b64u(json.dumps(_base_claims()).encode())
    alg_none_token = f"{alg_none_header}.{alg_none_payload}."
    with pytest.raises(InvalidAlgorithmError):
        await validator.validate_token(alg_none_token)

    # 9. HS256 key confusion rejected (attacker signs manually with RSA public key as HMAC secret)
    import hashlib
    import hmac

    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    public_pem = rsa_priv.public_key().public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo,
    )
    hs_header = _b64u(json.dumps({"alg": "HS256", "typ": "JWT", "kid": "rsa-key-1"}).encode())
    hs_payload = _b64u(json.dumps(_base_claims()).encode())
    signing_input = f"{hs_header}.{hs_payload}".encode("ascii")
    hs_sig = _b64u(hmac.new(public_pem, signing_input, hashlib.sha256).digest())
    hs256_token = f"{hs_header}.{hs_payload}.{hs_sig}"
    with pytest.raises(InvalidAlgorithmError):
        await validator.validate_token(hs256_token)


async def test_jwks_key_rotation_and_rate_limit(rsa_keys: tuple[Any, dict[str, Any]]) -> None:
    priv1, jwk1 = rsa_keys
    priv2, jwk2 = _generate_rsa_pair("rsa-key-2")

    validator, calls = _make_validator([{"keys": [jwk1]}, {"keys": [jwk1, jwk2]}])

    tok1 = jwt.encode(_base_claims(), priv1, algorithm="RS256", headers={"kid": "rsa-key-1"})
    await validator.validate_token(tok1)
    assert calls["count"] == 1

    # Token signed by newly rotated key triggers refresh and succeeds
    tok2 = jwt.encode(_base_claims(), priv2, algorithm="RS256", headers={"kid": "rsa-key-2"})
    p2 = await validator.validate_token(tok2)
    assert p2.subject == "user-uuid-123"
    assert calls["count"] == 2

    # Unknown key not in JWKS raises KeyNotFoundError
    priv3, _ = _generate_rsa_pair("unknown-kid")
    tok3 = jwt.encode(_base_claims(), priv3, algorithm="RS256", headers={"kid": "unknown-kid"})
    with pytest.raises(KeyNotFoundError):
        await validator.validate_token(tok3)


async def test_async_and_thread_safe_jwks_coalescing(rsa_keys: tuple[Any, dict[str, Any]]) -> None:
    priv1, jwk1 = rsa_keys
    validator, calls = _make_validator([{"keys": [jwk1]}])
    tok = jwt.encode(_base_claims(), priv1, algorithm="RS256", headers={"kid": "rsa-key-1"})

    # Concurrent async validations
    results = await asyncio.gather(*[validator.validate_token(tok) for _ in range(10)])
    assert all(r.subject == "user-uuid-123" for r in results)
    assert calls["count"] == 1

    # Concurrent sync thread validations on a fresh cache
    sync_validator, sync_calls = _make_validator([{"keys": [jwk1]}])
    with ThreadPoolExecutor(max_workers=6) as pool:
        sync_results = list(pool.map(sync_validator.validate_token_sync, [tok] * 10))
    assert all(r.subject == "user-uuid-123" for r in sync_results)
    assert sync_calls["count"] == 1


async def test_auth_config_for_realm_isolates_issuers_and_multi_issuer_validator(
    rsa_keys: tuple[Any, dict[str, Any]],
) -> None:
    from lokoon_auth import KeyNotFoundError, MultiIssuerJWTValidator

    priv_shared, jwk_shared = rsa_keys
    priv_iso, jwk_iso = _generate_rsa_pair("iso-kid-1")

    cfg_shared = AuthConfig.for_realm(
        base_url="http://localhost:8005",
        realm="lokoon",
        audiences=("lokoon-places-api",),
    )
    cfg_iso = AuthConfig.for_realm(
        base_url="http://localhost:8005",
        realm="partner-app",
        audiences=("partner-app-api",),
    )
    assert cfg_shared.issuer == "http://localhost:8005/realms/lokoon"
    assert cfg_iso.issuer == "http://localhost:8005/realms/partner-app"

    shared_cache = JWKSCache(
        cfg_shared.jwks_url,
        async_client=httpx.AsyncClient(
            transport=httpx.MockTransport(lambda _req: httpx.Response(200, json={"keys": [jwk_shared]}))
        ),
    )
    iso_cache = JWKSCache(
        cfg_iso.jwks_url,
        async_client=httpx.AsyncClient(
            transport=httpx.MockTransport(lambda _req: httpx.Response(200, json={"keys": [jwk_iso]}))
        ),
    )
    v_shared = JWTValidator(cfg_shared, jwks_cache=shared_cache)
    v_iso = JWTValidator(cfg_iso, jwks_cache=iso_cache)

    shared_claims = _base_claims(issuer=cfg_shared.issuer, audience="lokoon-places-api")
    iso_claims = _base_claims(issuer=cfg_iso.issuer, audience="partner-app-api")
    shared_tok = jwt.encode(shared_claims, priv_shared, algorithm="RS256", headers={"kid": "rsa-key-1"})
    iso_tok = jwt.encode(iso_claims, priv_iso, algorithm="RS256", headers={"kid": "iso-kid-1"})

    # Isolated validator rejects centralized 'lokoon' SSO token (different key & different issuer)
    with pytest.raises(KeyNotFoundError):
        await v_iso.validate_token(shared_tok)
    # Centralized validator rejects isolated realm token
    with pytest.raises(KeyNotFoundError):
        await v_shared.validate_token(iso_tok)

    # Even if signed with the same key, issuer validation blocks cross-realm token reuse
    same_key_wrong_iss = jwt.encode(shared_claims, priv_iso, algorithm="RS256", headers={"kid": "iso-kid-1"})
    with pytest.raises(InvalidIssuerError):
        await v_iso.validate_token(same_key_wrong_iss)

    # MultiIssuerJWTValidator verifies each against its own JWKS while rejecting unknown issuers
    multi = MultiIssuerJWTValidator(validators=[v_shared, v_iso])
    assert (await multi.validate_token(shared_tok)).issuer == cfg_shared.issuer
    assert (await multi.validate_token(iso_tok)).issuer == cfg_iso.issuer

    unknown_tok = jwt.encode(
        _base_claims(issuer="http://evil.example/realms/x", audience="partner-app-api"),
        priv_iso,
        algorithm="RS256",
        headers={"kid": "iso-kid-1"},
    )
    with pytest.raises(InvalidIssuerError):
        await multi.validate_token(unknown_tok)


def test_has_role_ignores_client_roles_without_client_id() -> None:
    from lokoon_auth.models import AuthenticatedPrincipal

    p = AuthenticatedPrincipal(
        subject="u",
        issuer="i",
        audiences=("a",),
        client_roles={"rogue-app": frozenset({"super_admin"})},
        all_roles=frozenset({"super_admin"}),
    )
    assert not p.has_role("super_admin")
    assert p.has_role("super_admin", client_id="rogue-app")


async def test_discovery_uses_jwks_uri_and_pins_issuer() -> None:
    issuer = "https://auth.lokoon.local/realms/lokoon"
    doc = {"issuer": issuer, "jwks_uri": "https://keys.lokoon.local/jwks"}

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/realms/lokoon/.well-known/openid-configuration"
        return httpx.Response(200, json=doc)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
        cfg = await AuthConfig.discover(issuer + "/", ["lokoon-places-api"], http_client=c)
        assert cfg.jwks_url == "https://keys.lokoon.local/jwks" and cfg.issuer == issuer
        doc["issuer"] = "https://evil.example/realms/lokoon"
        with pytest.raises(InvalidIssuerError):
            await AuthConfig.discover(issuer, ["lokoon-places-api"], http_client=c)


async def test_extra_check_hook(rsa_keys: tuple[Any, dict[str, Any]]) -> None:
    priv, jwk_ = rsa_keys
    validator, _ = _make_validator([{"keys": [jwk_]}])

    def tenant_pinned(p: Any) -> None:
        if p.raw_claims.get("organization_id") != "org-42":
            raise TokenInvalidError("wrong tenant")

    validator.extra_check = tenant_pinned
    ok = jwt.encode(_base_claims(), priv, algorithm="RS256", headers={"kid": "rsa-key-1"})
    assert (await validator.validate_token(ok)).subject == "user-uuid-123"
    other = {**_base_claims(), "organization_id": "org-1"}
    bad = jwt.encode(other, priv, algorithm="RS256", headers={"kid": "rsa-key-1"})
    with pytest.raises(TokenInvalidError, match="wrong tenant"):
        await validator.validate_token(bad)
    with pytest.raises(TokenInvalidError, match="wrong tenant"):
        validator.validate_token_sync(bad)
