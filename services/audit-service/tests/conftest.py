"""Shared test fixtures for audit-service."""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import jwt
import pytest
from audit_service.config import Settings
from audit_service.db import Base
from audit_service.main import create_app
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from lokoon_auth import AuthConfig, JWKSCache, JWTValidator


def _b64url_uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


@pytest.fixture(scope="session")
def rsa_keypair() -> dict[str, Any]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_numbers = private_key.public_key().public_numbers()
    kid = "audit-test-kid-1"
    jwk = {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": _b64url_uint(public_numbers.n),
        "e": _b64url_uint(public_numbers.e),
    }
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return {"private_key": private_key, "pem": pem, "kid": kid, "jwk": jwk}


@pytest.fixture
def jwt_factory(rsa_keypair: dict[str, Any]):
    def _make_token(
        *,
        sub: str = "user-123",
        roles: list[str] | None = None,
        scopes: str = "openid profile",
        aud: str = "lokoon-audit-service",
        iss: str = "http://localhost:8005/realms/lokoon",
        exp_delta: timedelta = timedelta(minutes=10),
        extra: dict[str, Any] | None = None,
    ) -> str:
        now = datetime.now(UTC)
        claims: dict[str, Any] = {
            "sub": sub,
            "iss": iss,
            "aud": aud,
            "iat": int(now.timestamp()),
            "nbf": int(now.timestamp()) - 5,
            "exp": int((now + exp_delta).timestamp()),
            "typ": "Bearer",
            "preferred_username": f"user-{sub}",
            "scope": scopes,
            "realm_access": {"roles": roles or []},
        }
        if extra:
            claims.update(extra)
        return jwt.encode(
            claims,
            rsa_keypair["pem"],
            algorithm="RS256",
            headers={"kid": rsa_keypair["kid"], "typ": "JWT"},
        )

    return _make_token


@pytest.fixture
async def audit_app(tmp_path, rsa_keypair: dict[str, Any]):
    db_path = tmp_path / "audit_test.db"
    db_url = f"sqlite+aiosqlite:///{db_path.as_posix()}"
    settings = Settings(
        database_url=db_url,
        rabbitmq_enabled=False,
        auth_issuer="http://localhost:8005/realms/lokoon",
        auth_jwks_url="http://localhost:8005/realms/lokoon/protocol/openid-connect/certs",
        auth_audiences="lokoon-audit-service",
        auth_failure_threshold=5,
        auth_failure_window_seconds=300,
    )

    jwks_transport = httpx.MockTransport(
        lambda request: httpx.Response(200, json={"keys": [rsa_keypair["jwk"]]})
    )
    async with httpx.AsyncClient(transport=jwks_transport) as jwks_http:
        jwks_cache = JWKSCache(settings.auth_jwks_url, async_client=jwks_http)
        validator = JWTValidator(
            AuthConfig(
                issuer=settings.auth_issuer,
                jwks_url=settings.auth_jwks_url,
                audiences=settings.audience_tuple,
            ),
            jwks_cache=jwks_cache,
        )
        app = create_app(settings, jwt_validator=validator)
        async with app.state.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        yield app
        await app.state.engine.dispose()
